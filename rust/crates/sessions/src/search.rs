//! Session search and preview (`sessions_search.py`).
//!
//! Owner: `S-B3` (implements [`crate::seam::SessionSearch`]).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use contracts::{es as contract_es, mcp as contract_mcp};
use memory_core::{Embedder, EsBackend, EsRequest, InputType, Method};
use regex::Regex;
use serde_json::{Map, json};
use tokio::sync::Notify;
use tracing::{info, warn};

use crate::seam::{Caller, Env, HttpError, Json, SessionSearch};

pub const LIMIT_MAX: usize = 50;
pub const Q_MAX_CHARS: usize = 1000;
pub const HOSTS_MAX: usize = 16;
pub const CWD_MAX_CHARS: usize = 4096;
pub const TEXT_BOOST: f64 = 2.0;
pub const TOOL_TEXT_BOOST: f64 = 0.5;
pub const RRF_K: usize = 60;
pub const KNN_K: usize = 100;
pub const KNN_NUM_CANDIDATES: usize = 1000;
pub const EMBED_TIMEOUT: Duration = Duration::from_millis(1500);
pub const EMBED_CACHE_SIZE: usize = 256;
pub const EMBED_INFLIGHT_MAX: usize = 8;
pub const RECENCY_WEIGHT: f64 = 0.05;
pub const RECENCY_HALF_LIFE_DAYS: f64 = 30.0;
pub const PREVIEW_SIZE: usize = 6;
pub const PREVIEW_FRAGMENT_SIZE: usize = 160;
pub const PREVIEW_RECENT: usize = 4;
pub const PREVIEW_RECENT_CHARS: usize = 400;

pub const SEARCH_FIELDS: [&str; 12] = [
    "session_key",
    "session_id",
    "host",
    "title",
    "cwd",
    "resume_cwd",
    "updated_at",
    "jsonl_exists",
    "archived",
    "archive_complete",
    "interactive",
    "entrypoint",
];

pub const PREVIEW_FIELDS: [&str; 29] = [
    "session_key",
    "session_id",
    "host",
    "title",
    "cwd",
    "resume_cwd",
    "updated_at",
    "jsonl_exists",
    "archived",
    "archive_complete",
    "interactive",
    "entrypoint",
    "project_dir",
    "jsonl_path",
    "resume_cwd_verified",
    "cwd_candidates",
    "title_source",
    "git_branch",
    "cc_version",
    "started_at",
    "message_count",
    "text_message_count",
    "has_subagents",
    "jsonl_checked_at",
    "archive_generation",
    "archive_bytes",
    "restored_from",
    "redact_version",
    "parser_version",
];

fn host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9-]{1,63}$").expect("valid host regex"))
}

fn since_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:?\d{2})?)?$")
            .expect("valid since regex")
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchRequest {
    pub q: String,
    pub mode: String,
    pub deep: bool,
    pub hosts: Option<Vec<String>>,
    pub cwd_prefix: Option<String>,
    pub include_headless: bool,
    pub include_sidechain: bool,
    pub since: Option<String>,
    pub limit: usize,
    pub supported_sources: Vec<String>,
}

struct InflightEntry {
    notify: Notify,
    result: Mutex<Option<Option<Vec<f32>>>>,
}

struct CacheState {
    order: VecDeque<String>,
    entries: HashMap<String, Vec<f32>>,
    inflight: HashMap<String, Arc<InflightEntry>>,
    max_size: usize,
}

impl CacheState {
    fn new(max_size: usize) -> Self {
        Self {
            order: VecDeque::new(),
            entries: HashMap::new(),
            inflight: HashMap::new(),
            max_size,
        }
    }

    fn get(&mut self, key: &str) -> Option<Vec<f32>> {
        let vec = self.entries.get(key)?.clone();
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        self.order.push_back(key.to_owned());
        Some(vec)
    }

    fn put(&mut self, key: String, vec: Vec<f32>) {
        if self.max_size == 0 {
            return;
        }
        if let Some(pos) = self.order.iter().position(|k| k == &key) {
            self.order.remove(pos);
        }
        self.entries.insert(key.clone(), vec);
        self.order.push_back(key);
        while self.order.len() > self.max_size {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }
}

/// Default [`SessionSearch`] implementation backed by `EsBackend`, `Embedder`, and an
/// in-process 256-entry query-embedding LRU cache.
pub struct DefaultSessionSearch {
    session_index: String,
    message_index: String,
    embed_timeout: Duration,
    cache: Mutex<CacheState>,
}

impl Default for DefaultSessionSearch {
    fn default() -> Self {
        Self::new(
            contract_es::SESSION_INDEX,
            contract_es::SESSION_MESSAGE_INDEX,
        )
    }
}

impl DefaultSessionSearch {
    pub fn new(session_index: impl Into<String>, message_index: impl Into<String>) -> Self {
        Self {
            session_index: session_index.into(),
            message_index: message_index.into(),
            embed_timeout: EMBED_TIMEOUT,
            cache: Mutex::new(CacheState::new(EMBED_CACHE_SIZE)),
        }
    }

    pub fn from_env(env: &Env) -> Self {
        let session_index = env
            .get("SESSION_INDEX")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| contract_es::SESSION_INDEX.to_owned());
        let message_index = env
            .get("SESSION_MESSAGE_INDEX")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| contract_es::SESSION_MESSAGE_INDEX.to_owned());
        Self::new(session_index, message_index)
    }

    #[cfg(test)]
    pub(crate) fn with_embed_timeout(mut self, timeout: Duration) -> Self {
        self.embed_timeout = timeout;
        self
    }

    async fn embed_query_bounded<M: Embedder>(&self, embedder: &M, q: &str) -> Option<Vec<f32>> {
        enum Action {
            Hit(Vec<f32>),
            Wait(Arc<InflightEntry>),
            Leader(Arc<InflightEntry>),
            Busy,
        }

        let action = {
            let mut state = self.cache.lock().expect("embed cache lock poisoned");
            if let Some(vec) = state.get(q) {
                Action::Hit(vec)
            } else if let Some(entry) = state.inflight.get(q) {
                Action::Wait(Arc::clone(entry))
            } else if state.inflight.len() >= EMBED_INFLIGHT_MAX {
                Action::Busy
            } else {
                let entry = Arc::new(InflightEntry {
                    notify: Notify::new(),
                    result: Mutex::new(None),
                });
                state.inflight.insert(q.to_owned(), Arc::clone(&entry));
                Action::Leader(entry)
            }
        };

        match action {
            Action::Hit(v) => Some(v),
            Action::Busy => None,
            Action::Wait(entry) => {
                let wait_fut = async {
                    loop {
                        let notified = entry.notify.notified();
                        if let Some(res) = entry.result.lock().expect("inflight lock").clone() {
                            return res;
                        }
                        notified.await;
                    }
                };
                tokio::time::timeout(self.embed_timeout, wait_fut)
                    .await
                    .unwrap_or(None)
            }
            Action::Leader(entry) => {
                struct LeaderGuard<'a> {
                    cache: &'a Mutex<CacheState>,
                    q: &'a str,
                    entry: &'a Arc<InflightEntry>,
                    completed: bool,
                }
                impl Drop for LeaderGuard<'_> {
                    fn drop(&mut self) {
                        if !self.completed {
                            let mut state = self.cache.lock().expect("embed cache lock poisoned");
                            state.inflight.remove(self.q);
                            drop(state);
                            *self.entry.result.lock().expect("inflight lock") = Some(None);
                            self.entry.notify.notify_waiters();
                        }
                    }
                }

                let mut guard = LeaderGuard {
                    cache: &self.cache,
                    q,
                    entry: &entry,
                    completed: false,
                };
                let inputs = [q.to_owned()];
                let res = tokio::time::timeout(
                    self.embed_timeout,
                    embedder.embed_batch(&inputs, InputType::Query),
                )
                .await;
                let vec = match res {
                    Ok(Ok(mut vecs)) if !vecs.is_empty() && !vecs[0].is_empty() => {
                        Some(vecs.swap_remove(0))
                    }
                    Ok(Ok(_)) => {
                        warn!("sessions_search: embedding failed: empty vector");
                        None
                    }
                    Ok(Err(_)) => {
                        warn!("sessions_search: embedding failed: EmbedError");
                        None
                    }
                    Err(_) => {
                        info!("sessions_search: embedding timeout");
                        None
                    }
                };

                {
                    let mut state = self.cache.lock().expect("embed cache lock poisoned");
                    state.inflight.remove(q);
                    if let Some(ref v) = vec {
                        state.put(q.to_owned(), v.clone());
                    }
                }
                *entry.result.lock().expect("inflight lock") = Some(vec.clone());
                entry.notify.notify_waiters();
                guard.completed = true;
                vec
            }
        }
    }
}

impl SessionSearch for DefaultSessionSearch {
    async fn search<E: EsBackend, M: Embedder>(
        &self,
        es: &E,
        embedder: &M,
        body: &Json,
        _caller: &Caller,
    ) -> Result<Json, HttpError> {
        let t0 = Instant::now();
        let req = parse_request(body)?;
        let now_secs = now_unix_secs_f64();
        let mut degraded: Option<&'static str> = None;

        let sessions = if req.q.is_empty() {
            let data = es_call(
                es,
                EsRequest::new(Method::Post, format!("/{}/_search", self.session_index))
                    .json(recent_body(&req)),
            )
            .await?;
            let mut out = Vec::new();
            if let Some(hits) = data
                .get("hits")
                .and_then(|h| h.get("hits"))
                .and_then(Json::as_array)
            {
                for h in hits {
                    let Some(src) = h.get("_source").and_then(Json::as_object) else {
                        continue;
                    };
                    if src.get("purged_at").is_some_and(|v| !v.is_null()) {
                        continue;
                    }
                    let mut row = public_fields(src, &SEARCH_FIELDS);
                    let sk_empty = row
                        .get("session_key")
                        .and_then(Json::as_str)
                        .is_none_or(str::is_empty);
                    if sk_empty && let Some(id) = h.get("_id") {
                        row.insert("session_key".to_owned(), id.clone());
                    }
                    let updated_at = src.get("updated_at").and_then(Json::as_str);
                    let score = round6(recency_nudge(updated_at, now_secs));
                    row.insert("score".to_owned(), json!(score));
                    row.insert("hit_count".to_owned(), json!(0));
                    out.push(Json::Object(row));
                }
            }
            out
        } else {
            let lex_req = EsRequest::new(Method::Post, format!("/{}/_search", self.message_index))
                .json(lexical_body(&req));

            let (lex_res, embed_vec): (Json, Option<Option<Vec<f32>>>) = if req.mode == "hybrid" {
                let lr = es_call(es, lex_req).await?;
                let ev = self.embed_query_bounded(embedder, &req.q).await;
                (lr, Some(ev))
            } else {
                (es_call(es, lex_req).await?, None)
            };

            let lex_hits = lex_res
                .get("hits")
                .and_then(|h| h.get("hits"))
                .and_then(Json::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let lex_keys = session_ranks(lex_hits);
            let mut bm25: HashMap<String, f64> = HashMap::new();
            for h in lex_hits {
                if let Some(sk) = h
                    .get("_source")
                    .and_then(|s| s.get("session_key"))
                    .and_then(Json::as_str)
                    && !bm25.contains_key(sk)
                {
                    let score = h.get("_score").and_then(Json::as_f64).unwrap_or(0.0);
                    bm25.insert(sk.to_owned(), score);
                }
            }

            let (base, candidates): (HashMap<String, f64>, Vec<String>) = match embed_vec {
                Some(Some(vec)) => {
                    let knn_res = es_call(
                        es,
                        EsRequest::new(Method::Post, format!("/{}/_search", self.message_index))
                            .json(knn_body(&req, &vec)),
                    )
                    .await?;
                    let knn_hits = knn_res
                        .get("hits")
                        .and_then(|h| h.get("hits"))
                        .and_then(Json::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let knn_keys = session_ranks(knn_hits);
                    let fused = rrf_fuse(&[&lex_keys, &knn_keys], RRF_K);
                    let keys: Vec<String> = fused.keys().cloned().collect();
                    (fused, keys)
                }
                Some(None) => {
                    degraded = Some(contract_mcp::DEGRADED_BM25_ONLY);
                    (bm25, lex_keys)
                }
                None => (bm25, lex_keys),
            };

            let meta = mget_sessions(es, &self.session_index, &candidates).await?;
            let counts = hit_counts(es, &self.message_index, &req, &candidates).await?;

            let mut rows: Vec<(f64, String, Map<String, Json>)> = Vec::new();
            for sk in candidates {
                let Some(src) = meta.get(&sk) else {
                    continue;
                };
                let mut row = public_fields(src, &SEARCH_FIELDS);
                row.insert("session_key".to_owned(), json!(sk));
                let updated_at = src.get("updated_at").and_then(Json::as_str);
                let raw_score = base.get(&sk).copied().unwrap_or(0.0)
                    * (1.0 + recency_nudge(updated_at, now_secs));
                let score = round6(raw_score);
                row.insert("score".to_owned(), json!(score));
                row.insert(
                    "hit_count".to_owned(),
                    json!(counts.get(&sk).copied().unwrap_or(0)),
                );
                rows.push((score, sk, row));
            }
            rows.sort_by(|a, b| {
                b.0.partial_cmp(&a.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.1.cmp(&b.1))
            });
            rows.truncate(req.limit);
            rows.into_iter().map(|(_, _, r)| Json::Object(r)).collect()
        };

        let took_ms = t0.elapsed().as_millis() as u64;
        let mut out = Map::new();
        out.insert("sessions".to_owned(), Json::Array(sessions));
        out.insert("took_ms".to_owned(), json!(took_ms));
        if let Some(d) = degraded {
            out.insert("degraded".to_owned(), json!(d));
        }
        Ok(Json::Object(out))
    }

    async fn preview<E: EsBackend>(
        &self,
        es: &E,
        session_key: &str,
        q: &str,
        _caller: &Caller,
        source_format: Option<&str>,
    ) -> Result<Json, HttpError> {
        let q = validate_query_str(q)?;
        let resp = es
            .call(EsRequest::new(
                Method::Get,
                format!("/{}/_doc/{session_key}", self.session_index),
            ))
            .await
            .map_err(|_| es_unavailable("preview get: EsError"))?;

        if resp.status == 404 {
            return Err(HttpError::new(404, "not_found"));
        }
        if resp.status != 200 {
            return Err(es_unavailable(&format!(
                "preview get: HTTP {}",
                resp.status
            )));
        }
        let found = resp
            .body
            .get("found")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let src = resp.body.get("_source").and_then(Json::as_object);
        let Some(src) = src.filter(|_| found) else {
            return Err(HttpError::new(404, "not_found"));
        };
        if src.get("purged_at").is_some_and(|v| !v.is_null()) {
            return Err(HttpError::new(404, "not_found"));
        }
        if is_agy_session_obj(src) && source_format != Some("agy-text/1") {
            return Err(HttpError::new(409, "unsupported_source"));
        }

        let mut session = public_fields(src, &PREVIEW_FIELDS);
        session.insert("session_key".to_owned(), json!(session_key));

        let mut snippets = Vec::new();
        if !q.is_empty() {
            let data = es_call(
                es,
                EsRequest::new(Method::Post, format!("/{}/_search", self.message_index))
                    .json(preview_match_body(session_key, &q)),
            )
            .await?;
            if let Some(hits) = data
                .get("hits")
                .and_then(|h| h.get("hits"))
                .and_then(Json::as_array)
            {
                for h in hits {
                    let hl = h.get("highlight");
                    let frag = hl
                        .and_then(|x| x.get("text"))
                        .and_then(Json::as_array)
                        .and_then(|a| a.first())
                        .or_else(|| {
                            hl.and_then(|x| x.get("tool_text"))
                                .and_then(Json::as_array)
                                .and_then(|a| a.first())
                        })
                        .and_then(Json::as_str);
                    let Some(frag) = frag else {
                        continue;
                    };
                    let s = h.get("_source");
                    snippets.push(json!({
                        "ts": s.and_then(|x| x.get("ts")).cloned().unwrap_or(Json::Null),
                        "role": s.and_then(|x| x.get("role")).cloned().unwrap_or(Json::Null),
                        "fragment": frag,
                    }));
                }
            }
        } else {
            let data = es_call(
                es,
                EsRequest::new(Method::Post, format!("/{}/_search", self.message_index))
                    .json(preview_recent_body(session_key)),
            )
            .await?;
            if let Some(hits) = data
                .get("hits")
                .and_then(|h| h.get("hits"))
                .and_then(Json::as_array)
            {
                for h in hits.iter().rev() {
                    let Some(s) = h.get("_source") else {
                        continue;
                    };
                    let Some(text) = s.get("text").and_then(Json::as_str) else {
                        continue;
                    };
                    let fragment: String = text.chars().take(PREVIEW_RECENT_CHARS).collect();
                    snippets.push(json!({
                        "ts": s.get("ts").cloned().unwrap_or(Json::Null),
                        "role": s.get("role").cloned().unwrap_or(Json::Null),
                        "fragment": fragment,
                    }));
                }
            }
        }

        Ok(json!({
            "session": Json::Object(session),
            "snippets": snippets,
        }))
    }
}

pub(crate) fn is_agy_session_obj(src: &Map<String, Json>) -> bool {
    [
        ("project_dir", "agy-"),
        ("entrypoint", "agy-"),
        ("jsonl_path", "agy:"),
    ]
    .iter()
    .any(|(field, prefix)| {
        src.get(*field)
            .and_then(Json::as_str)
            .is_some_and(|v| v.starts_with(prefix))
    })
}

fn bad_request(detail: &str) -> HttpError {
    let truncated: String = detail.chars().take(200).collect();
    HttpError {
        status: 400,
        code: "bad_request".to_owned(),
        extra: json!({"detail": truncated}),
    }
}

fn es_unavailable(msg: &str) -> HttpError {
    let _ = msg;
    HttpError::new(503, "es_unavailable")
}

async fn es_call<E: EsBackend>(es: &E, req: EsRequest) -> Result<Json, HttpError> {
    let resp = es
        .call(req)
        .await
        .map_err(|_| es_unavailable("transport error"))?;
    if !resp.is_success() {
        return Err(es_unavailable(&format!("HTTP {}", resp.status)));
    }
    if !resp.body.is_object() {
        return Err(es_unavailable("malformed response"));
    }
    Ok(resp.body)
}

async fn mget_sessions<E: EsBackend>(
    es: &E,
    session_index: &str,
    keys: &[String],
) -> Result<HashMap<String, Map<String, Json>>, HttpError> {
    if keys.is_empty() {
        return Ok(HashMap::new());
    }
    let mut source_fields: Vec<&str> = SEARCH_FIELDS.to_vec();
    source_fields.push("purged_at");
    let req = EsRequest::new(Method::Post, format!("/{session_index}/_mget"))
        .query("_source", &source_fields.join(","))
        .json(json!({"ids": keys}));
    let data = es_call(es, req).await?;
    let mut out = HashMap::new();
    if let Some(docs) = data.get("docs").and_then(Json::as_array) {
        for d in docs {
            let found = d.get("found").and_then(Json::as_bool).unwrap_or(false);
            if !found {
                continue;
            }
            let Some(src) = d.get("_source").and_then(Json::as_object) else {
                continue;
            };
            if src.get("purged_at").is_some_and(|v| !v.is_null()) {
                continue;
            }
            if let Some(id) = d.get("_id").and_then(Json::as_str) {
                out.insert(id.to_owned(), src.clone());
            }
        }
    }
    Ok(out)
}

async fn hit_counts<E: EsBackend>(
    es: &E,
    message_index: &str,
    req: &SearchRequest,
    keys: &[String],
) -> Result<HashMap<String, u64>, HttpError> {
    if keys.is_empty() {
        return Ok(HashMap::new());
    }
    let data = es_call(
        es,
        EsRequest::new(Method::Post, format!("/{message_index}/_search"))
            .json(hit_count_body(req, keys)),
    )
    .await?;
    let mut out = HashMap::new();
    if let Some(buckets) = data
        .get("aggregations")
        .and_then(|a| a.get("per_session"))
        .and_then(|p| p.get("buckets"))
        .and_then(Json::as_array)
    {
        for b in buckets {
            if let Some(k) = b.get("key").and_then(Json::as_str) {
                let c = b.get("doc_count").and_then(Json::as_u64).unwrap_or(0);
                out.insert(k.to_owned(), c);
            }
        }
    }
    Ok(out)
}

fn public_fields(src: &Map<String, Json>, fields: &[&str]) -> Map<String, Json> {
    let mut out = Map::new();
    for &f in fields {
        let val = src.get(f).cloned().unwrap_or(Json::Null);
        out.insert(f.to_owned(), val);
    }
    out
}

pub fn validate_query_str(q: &str) -> Result<String, HttpError> {
    if q.chars().count() > Q_MAX_CHARS {
        return Err(bad_request(&format!(
            "q is longer than {Q_MAX_CHARS} characters"
        )));
    }
    Ok(q.trim().to_owned())
}

pub fn parse_request(body: &Json) -> Result<SearchRequest, HttpError> {
    let obj = body
        .as_object()
        .ok_or_else(|| bad_request("body must be a JSON object"))?;

    let mode = match obj.get("mode") {
        None | Some(Json::Null) => "lexical".to_owned(),
        Some(Json::String(s)) if s.is_empty() => "lexical".to_owned(),
        Some(Json::String(s)) if s == "lexical" || s == "hybrid" => s.clone(),
        _ => return Err(bad_request("mode must be lexical or hybrid")),
    };

    let limit = match obj.get("limit") {
        None | Some(Json::Null) => LIMIT_MAX,
        Some(v) => {
            let n = v.as_i64().ok_or_else(|| {
                bad_request(&format!("limit must be an integer in 1..{LIMIT_MAX}"))
            })?;
            if !(1..=LIMIT_MAX as i64).contains(&n) {
                return Err(bad_request(&format!(
                    "limit must be an integer in 1..{LIMIT_MAX}"
                )));
            }
            n as usize
        }
    };

    let hosts = match obj.get("hosts") {
        None | Some(Json::Null) => None,
        Some(Json::Array(arr)) => {
            if arr.len() > HOSTS_MAX {
                return Err(bad_request("hosts must be a list of host labels"));
            }
            let mut set = BTreeSet::new();
            for item in arr {
                let s = item
                    .as_str()
                    .filter(|s| host_re().is_match(s))
                    .ok_or_else(|| bad_request("hosts must be a list of host labels"))?;
                set.insert(s.to_owned());
            }
            if set.is_empty() {
                None
            } else {
                Some(set.into_iter().collect())
            }
        }
        _ => return Err(bad_request("hosts must be a list of host labels")),
    };

    let cwd_prefix = match obj.get("cwd_prefix") {
        None | Some(Json::Null) => None,
        Some(Json::String(s)) => {
            if s.is_empty() || s.chars().count() > CWD_MAX_CHARS {
                return Err(bad_request("cwd_prefix must be a non-empty path"));
            }
            let stripped = s.trim_end_matches('/');
            Some(if stripped.is_empty() {
                "/".to_owned()
            } else {
                stripped.to_owned()
            })
        }
        _ => return Err(bad_request("cwd_prefix must be a non-empty path")),
    };

    let since = match obj.get("since") {
        None | Some(Json::Null) => None,
        Some(Json::String(s)) if since_re().is_match(s) => Some(s.clone()),
        _ => return Err(bad_request("since must be an ISO 8601 timestamp")),
    };

    let supported_sources = match obj.get("supported_sources") {
        None => vec!["claude".to_owned(), "codex".to_owned()],
        Some(Json::Array(arr)) if !arr.is_empty() && arr.len() <= 3 => {
            let mut set = BTreeSet::new();
            for item in arr {
                let s = item
                    .as_str()
                    .filter(|s| matches!(*s, "claude" | "codex" | "agy"))
                    .ok_or_else(|| {
                        bad_request(
                            "supported_sources must be a nonempty list of claude, codex, agy",
                        )
                    })?;
                set.insert(s.to_owned());
            }
            set.into_iter().collect()
        }
        _ => {
            return Err(bad_request(
                "supported_sources must be a nonempty list of claude, codex, agy",
            ));
        }
    };

    let q = match obj.get("q") {
        None | Some(Json::Null) => String::new(),
        Some(Json::String(s)) => validate_query_str(s)?,
        _ => return Err(bad_request("q must be a string")),
    };

    let deep = parse_bool(obj.get("deep"), "deep", false)?;
    let include_headless = parse_bool(obj.get("include_headless"), "include_headless", false)?;
    let include_sidechain = parse_bool(obj.get("include_sidechain"), "include_sidechain", false)?;

    Ok(SearchRequest {
        q,
        mode,
        deep,
        hosts,
        cwd_prefix,
        include_headless,
        include_sidechain,
        since,
        limit,
        supported_sources,
    })
}

fn parse_bool(val: Option<&Json>, name: &str, default: bool) -> Result<bool, HttpError> {
    match val {
        None | Some(Json::Null) => Ok(default),
        Some(Json::Bool(b)) => Ok(*b),
        _ => Err(bad_request(&format!("{name} must be a boolean"))),
    }
}

pub fn cwd_clause(prefix: &str) -> Json {
    if prefix == "/" {
        json!({"prefix": {"cwd": "/"}})
    } else {
        json!({
            "bool": {
                "should": [
                    {"term": {"cwd": prefix}},
                    {"prefix": {"cwd": format!("{prefix}/")}}
                ],
                "minimum_should_match": 1
            }
        })
    }
}

pub fn source_filters(req: &SearchRequest, messages: bool) -> Vec<Json> {
    let families: [(&str, Json); 2] = if messages {
        [
            ("agy", json!({"prefix": {"uuid": "agy:"}})),
            ("codex", json!({"prefix": {"uuid": "codex-"}})),
        ]
    } else {
        [
            (
                "agy",
                json!({
                    "bool": {
                        "should": [
                            {"prefix": {"project_dir": "agy-"}},
                            {"prefix": {"entrypoint": "agy-"}}
                        ],
                        "minimum_should_match": 1
                    }
                }),
            ),
            (
                "codex",
                json!({
                    "bool": {
                        "should": [
                            {"prefix": {"project_dir": "codex-"}},
                            {"prefix": {"entrypoint": "codex-"}}
                        ],
                        "minimum_should_match": 1
                    }
                }),
            ),
        ]
    };

    if req.supported_sources.iter().any(|s| s == "claude") {
        let excluded: Vec<Json> = families
            .into_iter()
            .filter(|(s, _)| !req.supported_sources.iter().any(|x| x == s))
            .map(|(_, clause)| clause)
            .collect();
        if excluded.is_empty() {
            Vec::new()
        } else {
            vec![json!({"bool": {"must_not": excluded}})]
        }
    } else {
        let should: Vec<Json> = families
            .into_iter()
            .filter(|(s, _)| req.supported_sources.iter().any(|x| x == s))
            .map(|(_, clause)| clause)
            .collect();
        vec![json!({"bool": {"should": should, "minimum_should_match": 1}})]
    }
}

pub fn message_filters(req: &SearchRequest) -> Vec<Json> {
    let mut f = Vec::new();
    if let Some(ref hosts) = req.hosts {
        f.push(json!({"terms": {"host": hosts}}));
    }
    if let Some(ref cwd) = req.cwd_prefix {
        f.push(cwd_clause(cwd));
    }
    if !req.include_headless {
        f.push(json!({"term": {"interactive": true}}));
    }
    if !req.include_sidechain {
        f.push(json!({"term": {"is_sidechain": false}}));
    }
    if let Some(ref since) = req.since {
        f.push(json!({"range": {"ts": {"gte": since}}}));
    }
    f.extend(source_filters(req, true));
    f
}

pub fn session_filters(req: &SearchRequest) -> Vec<Json> {
    let mut f = vec![json!({"bool": {"must_not": [{"exists": {"field": "purged_at"}}]}})];
    if let Some(ref hosts) = req.hosts {
        f.push(json!({"terms": {"host": hosts}}));
    }
    if let Some(ref cwd) = req.cwd_prefix {
        f.push(cwd_clause(cwd));
    }
    if !req.include_headless {
        f.push(json!({"term": {"interactive": true}}));
    }
    if let Some(ref since) = req.since {
        f.push(json!({"range": {"updated_at": {"gte": since}}}));
    }
    f.extend(source_filters(req, false));
    f
}

fn match_fields(deep: bool) -> Vec<String> {
    let mut fields = vec![format!("text^{TEXT_BOOST}")];
    if deep {
        fields.push(format!("tool_text^{TOOL_TEXT_BOOST}"));
    }
    fields
}

fn match_query(q: &str, deep: bool) -> Json {
    json!({
        "multi_match": {
            "query": q,
            "fields": match_fields(deep),
            "operator": "and"
        }
    })
}

pub fn lexical_body(req: &SearchRequest) -> Json {
    json!({
        "size": LIMIT_MAX,
        "_source": ["session_key"],
        "track_total_hits": false,
        "query": {
            "bool": {
                "must": [match_query(&req.q, req.deep)],
                "filter": message_filters(req)
            }
        },
        "collapse": {"field": "session_key"}
    })
}

pub fn knn_body(req: &SearchRequest, vector: &[f32]) -> Json {
    json!({
        "size": KNN_K,
        "_source": ["session_key"],
        "track_total_hits": false,
        "knn": {
            "field": "embedding",
            "query_vector": vector,
            "k": KNN_K,
            "num_candidates": KNN_NUM_CANDIDATES,
            "filter": {"bool": {"filter": message_filters(req)}}
        }
    })
}

pub fn hit_count_body(req: &SearchRequest, keys: &[String]) -> Json {
    let mut filters = vec![
        match_query(&req.q, req.deep),
        json!({"terms": {"session_key": keys}}),
    ];
    filters.extend(message_filters(req));
    json!({
        "size": 0,
        "track_total_hits": false,
        "query": {"bool": {"filter": filters}},
        "aggs": {"per_session": {"terms": {"field": "session_key", "size": keys.len()}}}
    })
}

pub fn recent_body(req: &SearchRequest) -> Json {
    json!({
        "size": req.limit,
        "_source": SEARCH_FIELDS,
        "track_total_hits": false,
        "query": {"bool": {"filter": session_filters(req)}},
        "sort": [{"updated_at": {"order": "desc", "missing": "_last"}}]
    })
}

pub fn preview_match_body(session_key: &str, q: &str) -> Json {
    json!({
        "size": PREVIEW_SIZE,
        "_source": ["ts", "role"],
        "track_total_hits": false,
        "query": {
            "bool": {
                "must": [{"multi_match": {"query": q, "fields": ["text", "tool_text"], "operator": "and"}}],
                "filter": [{"term": {"session_key": session_key}}]
            }
        },
        "highlight": {
            "fields": {"text": {}, "tool_text": {}},
            "fragment_size": PREVIEW_FRAGMENT_SIZE,
            "number_of_fragments": 1
        }
    })
}

pub fn preview_recent_body(session_key: &str) -> Json {
    json!({
        "size": PREVIEW_RECENT,
        "_source": ["ts", "role", "text"],
        "track_total_hits": false,
        "query": {
            "bool": {
                "filter": [
                    {"term": {"session_key": session_key}},
                    {"exists": {"field": "text"}}
                ]
            }
        },
        "sort": [{"ts": {"order": "desc"}}]
    })
}

pub fn session_ranks(hits: &[Json]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for h in hits {
        if let Some(sk) = h
            .get("_source")
            .and_then(|s| s.get("session_key"))
            .and_then(Json::as_str)
            && seen.insert(sk.to_owned())
        {
            out.push(sk.to_owned());
        }
    }
    out
}

pub fn rrf_fuse(legs: &[&[String]], k: usize) -> HashMap<String, f64> {
    let mut scores = HashMap::new();
    let kf = k as f64;
    for leg in legs {
        for (rank, id) in leg.iter().enumerate() {
            *scores.entry(id.clone()).or_insert(0.0) += 1.0 / (kf + (rank as f64) + 1.0);
        }
    }
    scores
}

fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

pub fn recency_nudge(updated_at: Option<&str>, now_unix_secs: f64) -> f64 {
    let Some(ts_str) = updated_at else {
        return 0.0;
    };
    let Some(ts_secs) = parse_iso_unix_secs(ts_str) else {
        return 0.0;
    };
    let age_days = ((now_unix_secs - ts_secs) / 86_400.0).max(0.0);
    RECENCY_WEIGHT * 2.0_f64.powf(-age_days / RECENCY_HALF_LIFE_DAYS)
}

fn now_unix_secs_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Parse an ISO 8601 timestamp (`YYYY-MM-DD[T...]`) into seconds since the Unix epoch.
pub(crate) fn parse_iso_unix_secs(s: &str) -> Option<f64> {
    let s = s.trim();
    if s.len() < 10 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if s.len() == 10 {
        return Some((days * 86_400) as f64);
    }
    if bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ' {
        return None;
    }
    let rest = &s[11..];
    // Split timezone suffix if present.
    let (time_part, tz_offset_secs) = if let Some(stripped) = rest.strip_suffix('Z') {
        (stripped, 0_i64)
    } else if let Some(pos) = rest.rfind(['+', '-']) {
        let tz = &rest[pos..];
        let sign = if tz.starts_with('-') { -1 } else { 1 };
        let tz_digits = &tz[1..];
        let (th, tm): (i64, i64) = if let Some((h, m)) = tz_digits.split_once(':') {
            (h.parse().ok()?, m.parse().ok()?)
        } else if tz_digits.len() == 4 {
            (tz_digits[0..2].parse().ok()?, tz_digits[2..4].parse().ok()?)
        } else if tz_digits.len() == 2 {
            (tz_digits.parse().ok()?, 0)
        } else {
            return None;
        };
        (&rest[..pos], sign * (th * 3600 + tm * 60))
    } else {
        (rest, 0)
    };

    let (hms, frac) = match time_part.split_once('.') {
        Some((a, b)) => {
            let f: f64 = format!("0.{b}").parse().ok()?;
            (a, f)
        }
        None => (time_part, 0.0),
    };
    let parts: Vec<&str> = hms.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let hour: i64 = parts[0].parse().ok()?;
    let min: i64 = parts[1].parse().ok()?;
    let sec: i64 = if parts.len() == 3 {
        parts[2].parse().ok()?
    } else {
        0
    };
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }
    let total = days * 86_400 + hour * 3600 + min * 60 + sec - tz_offset_secs;
    Some((total as f64) + frac)
}

/// Howard Hinnant's days-from-civil algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_core::{EmbedError, EsError, EsResponse};
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn test_caller() -> Caller {
        Caller {
            sub: "u1".to_owned(),
            client_id: "c1".to_owned(),
            grant: "authorization_code".to_owned(),
            agent: "u1".to_owned(),
            host: Some("h1".to_owned()),
            scope: "sessions:read".to_owned(),
        }
    }

    type EsHandler = Box<dyn Fn(&EsRequest) -> Result<EsResponse, EsError> + Send + Sync>;

    struct MockEs {
        handler: EsHandler,
    }

    impl EsBackend for MockEs {
        fn call(
            &self,
            request: EsRequest,
        ) -> impl Future<Output = Result<EsResponse, EsError>> + Send {
            std::future::ready((self.handler)(&request))
        }
    }

    struct MockEmbedder {
        calls: AtomicUsize,
        delay: Duration,
        fail: bool,
    }

    impl Embedder for MockEmbedder {
        fn dimensions(&self) -> usize {
            3
        }

        fn embed_batch(
            &self,
            inputs: &[String],
            _input_type: InputType,
        ) -> impl Future<Output = Result<Vec<Vec<f32>>, EmbedError>> + Send {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let delay = self.delay;
            let fail = self.fail;
            let n = inputs.len();
            async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if fail {
                    Err(EmbedError("down".to_owned()))
                } else {
                    Ok(vec![vec![0.1, 0.2, 0.3]; n])
                }
            }
        }
    }

    #[test]
    fn parse_request_validates_fields_and_defaults() {
        let req = parse_request(&json!({})).unwrap();
        assert_eq!(req.mode, "lexical");
        assert_eq!(req.limit, LIMIT_MAX);
        assert_eq!(req.supported_sources, vec!["claude", "codex"]);
        assert_eq!(req.q, "");

        let req = parse_request(&json!({
            "q": "  hello  ",
            "mode": "hybrid",
            "limit": 10,
            "hosts": ["b", "a", "b"],
            "cwd_prefix": "/tmp/proj/",
            "since": "2026-01-01T00:00:00Z",
            "supported_sources": ["agy", "claude"]
        }))
        .unwrap();
        assert_eq!(req.q, "hello");
        assert_eq!(req.mode, "hybrid");
        assert_eq!(req.limit, 10);
        assert_eq!(req.hosts, Some(vec!["a".to_owned(), "b".to_owned()]));
        assert_eq!(req.cwd_prefix.as_deref(), Some("/tmp/proj"));
        assert_eq!(req.supported_sources, vec!["agy", "claude"]);

        for bad in [
            json!([]),
            json!({"mode": "vector"}),
            json!({"limit": 0}),
            json!({"limit": 51}),
            json!({"limit": true}),
            json!({"hosts": ["BAD_HOST"]}),
            json!({"cwd_prefix": ""}),
            json!({"since": "yesterday"}),
            json!({"supported_sources": []}),
            json!({"supported_sources": ["unknown"]}),
            json!({"deep": "yes"}),
            json!({"q": 123}),
        ] {
            let err = parse_request(&bad).unwrap_err();
            assert_eq!(err.status, 400);
            assert_eq!(err.code, "bad_request");
        }
    }

    #[test]
    fn lexical_and_hybrid_search_with_lru_cache_and_degradation() {
        let es = MockEs {
            handler: Box::new(|req| {
                if req.path.ends_with("/_search") && req.path.contains("memory-session-message") {
                    if let memory_core::EsBody::Json(ref b) = req.body {
                        if b.get("aggs").is_some() {
                            return Ok(EsResponse {
                                status: 200,
                                body: json!({
                                    "aggregations": {
                                        "per_session": {
                                            "buckets": [{"key": "sk_1", "doc_count": 3}]
                                        }
                                    }
                                }),
                            });
                        }
                        if b.get("knn").is_some() {
                            return Ok(EsResponse {
                                status: 200,
                                body: json!({
                                    "hits": {"hits": [{"_source": {"session_key": "sk_2"}}]}
                                }),
                            });
                        }
                    }
                    return Ok(EsResponse {
                        status: 200,
                        body: json!({
                            "hits": {"hits": [{"_source": {"session_key": "sk_1"}, "_score": 5.0}]}
                        }),
                    });
                }
                if req.path.ends_with("/_mget") {
                    return Ok(EsResponse {
                        status: 200,
                        body: json!({
                            "docs": [
                                {"_id": "sk_1", "found": true, "_source": {"session_key": "sk_1", "host": "h1", "updated_at": "2026-12-20T00:00:00Z"}},
                                {"_id": "sk_2", "found": true, "_source": {"session_key": "sk_2", "host": "h1", "updated_at": "2026-12-20T00:00:00Z"}}
                            ]
                        }),
                    });
                }
                unreachable!("unexpected ES request: {:?}", req);
            }),
        };

        let search = DefaultSessionSearch::default();
        let caller = test_caller();
        let embedder = MockEmbedder {
            calls: AtomicUsize::new(0),
            delay: Duration::ZERO,
            fail: false,
        };

        let res1 = block_on(search.search(
            &es,
            &embedder,
            &json!({"q": "rust", "mode": "hybrid"}),
            &caller,
        ))
        .unwrap();
        assert!(res1.get("degraded").is_none());
        assert_eq!(res1["sessions"].as_array().unwrap().len(), 2);
        assert_eq!(embedder.calls.load(Ordering::SeqCst), 1);

        // Second call with the same query hits the LRU cache.
        let res2 = block_on(search.search(
            &es,
            &embedder,
            &json!({"q": "rust", "mode": "hybrid"}),
            &caller,
        ))
        .unwrap();
        assert_eq!(res2["sessions"].as_array().unwrap().len(), 2);
        assert_eq!(embedder.calls.load(Ordering::SeqCst), 1);

        // Timeout degrades to bm25-only.
        let slow_search =
            DefaultSessionSearch::default().with_embed_timeout(Duration::from_millis(10));
        let slow_embedder = MockEmbedder {
            calls: AtomicUsize::new(0),
            delay: Duration::from_millis(50),
            fail: false,
        };
        let res3 = block_on(slow_search.search(
            &es,
            &slow_embedder,
            &json!({"q": "timeout", "mode": "hybrid"}),
            &caller,
        ))
        .unwrap();
        assert_eq!(res3["degraded"], "bm25-only");
        assert_eq!(res3["sessions"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn preview_checks_purged_and_agy_source_format() {
        let es = MockEs {
            handler: Box::new(|req| {
                if req.path == "/memory-session/_doc/sk_agy" {
                    return Ok(EsResponse {
                        status: 200,
                        body: json!({
                            "found": true,
                            "_source": {
                                "session_key": "sk_agy",
                                "project_dir": "agy-uuid",
                                "entrypoint": "agy-text/1"
                            }
                        }),
                    });
                }
                if req.path == "/memory-session-message/_search" {
                    return Ok(EsResponse {
                        status: 200,
                        body: json!({
                            "hits": {"hits": [
                                {"_source": {"ts": "2026-12-20T00:00:00Z", "role": "user"}, "highlight": {"text": ["<em>hi</em>"]}}
                            ]}
                        }),
                    });
                }
                Ok(EsResponse {
                    status: 404,
                    body: Json::Null,
                })
            }),
        };
        let search = DefaultSessionSearch::default();
        let caller = test_caller();

        let err = block_on(search.preview(&es, "sk_agy", "hi", &caller, None)).unwrap_err();
        assert_eq!(err.status, 409);
        assert_eq!(err.code, "unsupported_source");

        let ok =
            block_on(search.preview(&es, "sk_agy", "hi", &caller, Some("agy-text/1"))).unwrap();
        assert_eq!(ok["snippets"][0]["fragment"], "<em>hi</em>");
    }

    #[test]
    fn dropped_leader_future_cleans_up_inflight() {
        let es = MockEs {
            handler: Box::new(|req| {
                if req.path.ends_with("/_search") {
                    return Ok(EsResponse {
                        status: 200,
                        body: json!({"hits": {"hits": []}}),
                    });
                }
                Ok(EsResponse {
                    status: 200,
                    body: json!({"docs": []}),
                })
            }),
        };
        let search = DefaultSessionSearch::default();
        let caller = test_caller();
        let slow_embedder = MockEmbedder {
            calls: AtomicUsize::new(0),
            delay: Duration::from_secs(5),
            fail: false,
        };

        block_on(async {
            let body = json!({"q": "drop-me", "mode": "hybrid"});
            let fut = search.search(&es, &slow_embedder, &body, &caller);
            let timed_out = tokio::time::timeout(Duration::from_millis(10), fut).await;
            assert!(timed_out.is_err());
            assert!(search.cache.lock().unwrap().inflight.is_empty());
        });

        let fast_embedder = MockEmbedder {
            calls: AtomicUsize::new(0),
            delay: Duration::ZERO,
            fail: false,
        };
        let res = block_on(search.search(
            &es,
            &fast_embedder,
            &json!({"q": "drop-me", "mode": "hybrid"}),
            &caller,
        ))
        .unwrap();
        assert_eq!(fast_embedder.calls.load(Ordering::SeqCst), 1);
        assert!(res.get("degraded").is_none());
    }
}
