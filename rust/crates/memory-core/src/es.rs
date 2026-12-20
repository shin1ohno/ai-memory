//! Elasticsearch backend operations (`es_backend.py`).
//!
//! Owner: `S-A2`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::LazyLock;
use std::task::{Context, Poll};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use contracts::es::{
    ALL_ALIAS, BROWSE_MAX_LIMIT, CHUNK_OVERLAP, CHUNK_SIZE, EPISODE_INDEX, EPISODE_TTL_DAYS,
    FACT_INDEX, FORGET_SENTINEL, INGEST_JOB_THRESHOLD, KNOWLEDGE_INDEX, RRF_K, STATS_INDEX,
    recall_fetch,
};
use contracts::identity::{Grant, authorize_supersede};
use contracts::mcp::POLICY_DENIED_MESSAGE;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::enrich::{EnrichConfig, Enrichment, enrich};
use crate::rerank::{
    ClaudeClient, MemoryLabels, RerankCandidate, RerankConfig, rerank_candidates, switch_on,
};
use crate::scoring::{composite, format_iso_utc, now_unix_secs, rrf_fuse};
use crate::voyage::{embed_documents, embed_query};
use crate::{EmbedError, Embedder, EsBackend, EsError, EsRequest, EsResponse, Method};

pub const MIGRATION_BUCKET_PARENT: &str = "cognee";
pub const DOC_CHUNK_FETCH_LIMIT: usize = 2000;
const JOIN_MIN_OVERLAP: usize = 8;
const JOIN_MAX_OVERLAP: usize = 200;

const SUPERSEDE_SCRIPT: &str =
    "ctx._source.superseded_by = params.sb; ctx._source.superseded_at = params.at;";

const TAG_UNION_SCRIPT: &str = "if (ctx._source.tags == null) { ctx._source.tags = new ArrayList(); } for (t in params.tags) { if (!ctx._source.tags.contains(t)) { ctx._source.tags.add(t); } }";

static ES_TYPE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]{0,70}_exception$").unwrap());

/// Configuration for [`EsBackend`] operations (`C-OPS-2`, `es_backend.py:39-50`).
#[derive(Clone, Debug)]
pub struct EsConfig {
    pub es_user: String,
    pub embedding_dims: usize,
    pub fact_index: String,
    pub knowledge_index: String,
    pub episode_index: String,
    pub stats_index: String,
    pub all_alias: String,
    pub claude_rerank: bool,
    pub claude_enrich: bool,
    pub claude_enrich_embed: bool,
    pub rerank: RerankConfig,
    pub enrich: EnrichConfig,
}

impl Default for EsConfig {
    fn default() -> Self {
        EsConfig {
            es_user: "elastic".to_owned(),
            embedding_dims: contracts::embedding::DEFAULT_DIMENSIONS,
            fact_index: FACT_INDEX.to_owned(),
            knowledge_index: KNOWLEDGE_INDEX.to_owned(),
            episode_index: EPISODE_INDEX.to_owned(),
            stats_index: STATS_INDEX.to_owned(),
            all_alias: ALL_ALIAS.to_owned(),
            claude_rerank: false,
            claude_enrich: false,
            claude_enrich_embed: false,
            rerank: RerankConfig::default(),
            enrich: EnrichConfig::default(),
        }
    }
}

impl EsConfig {
    pub fn from_env() -> Self {
        let env_or = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_owned());
        let embedding_dims = std::env::var("EMBEDDING_DIMENSIONS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(contracts::embedding::DEFAULT_DIMENSIONS);
        EsConfig {
            es_user: env_or("ES_USER", "elastic"),
            embedding_dims,
            fact_index: env_or("FACT_INDEX", FACT_INDEX),
            knowledge_index: env_or("KNOWLEDGE_INDEX", KNOWLEDGE_INDEX),
            episode_index: env_or("EPISODE_INDEX", EPISODE_INDEX),
            stats_index: env_or("STATS_INDEX", STATS_INDEX),
            all_alias: env_or("ALL_ALIAS", ALL_ALIAS),
            claude_rerank: switch_on(std::env::var("CLAUDE_RERANK").ok().as_deref()),
            claude_enrich: switch_on(std::env::var("CLAUDE_ENRICH").ok().as_deref()),
            claude_enrich_embed: switch_on(std::env::var("CLAUDE_ENRICH_EMBED").ok().as_deref()),
            rerank: RerankConfig::from_env(),
            enrich: EnrichConfig::from_env(),
        }
    }

    pub fn index_for(&self, memory_type: Option<&str>) -> &str {
        match memory_type {
            Some("fact") => &self.fact_index,
            Some("knowledge") => &self.knowledge_index,
            Some("episode") => &self.episode_index,
            _ => &self.all_alias,
        }
    }
}

/// Errors returned by `memory_core::es` operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendError {
    Es(EsError),
    EsStatus {
        status: u16,
        method: Method,
        path: String,
        summary: String,
    },
    Embed(EmbedError),
    Query(String),
    Authz(String),
    PolicyDenied,
    NotFound(String),
    Bulk(String),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackendError::Es(e) => write!(f, "{e}"),
            BackendError::EsStatus {
                status,
                method,
                path,
                summary,
            } => write!(f, "ES {status} {} {path} ({summary})", method.as_str()),
            BackendError::Embed(e) => write!(f, "{e}"),
            BackendError::Query(m) => f.write_str(m),
            BackendError::Authz(m) => f.write_str(m),
            BackendError::PolicyDenied => f.write_str(POLICY_DENIED_MESSAGE),
            BackendError::NotFound(m) => f.write_str(m),
            BackendError::Bulk(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for BackendError {}

impl From<EsError> for BackendError {
    fn from(value: EsError) -> Self {
        BackendError::Es(value)
    }
}

impl From<EmbedError> for BackendError {
    fn from(value: EmbedError) -> Self {
        BackendError::Embed(value)
    }
}

// --------------------------------------------------------------------------- //
// Pure text / hash / UUID helpers
// --------------------------------------------------------------------------- //

/// Character-window chunking with overlap (`es_backend.py:117`).
pub fn chunk_text(text: &str, size: usize, overlap: usize) -> Vec<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= size {
        return vec![trimmed.to_owned()];
    }

    let mut chunks = Vec::new();
    let mut start = 0usize;
    let half = (size as f64) * 0.5;

    while start < chars.len() {
        let mut end = (start + size).min(chars.len());
        if end < chars.len() {
            let window: String = chars[start..end].iter().collect();
            for sep in ["\n\n", "\n", ". ", " "] {
                if let Some(byte_idx) = window.rfind(sep) {
                    let char_idx = window[..byte_idx].chars().count();
                    if (char_idx as f64) > half {
                        end = start + char_idx + sep.chars().count();
                        break;
                    }
                }
            }
        }
        let chunk: String = chars[start..end].iter().collect();
        let chunk_trimmed = chunk.trim().to_owned();
        if !chunk_trimmed.is_empty() {
            chunks.push(chunk_trimmed);
        }
        if end >= chars.len() {
            break;
        }
        start = end.saturating_sub(overlap).max(start + 1);
    }
    chunks
}

/// Reassemble `chunk_text()` output by dropping repeated overlaps (`es_backend.py:1193`).
pub fn join_chunks(chunks: &[String]) -> String {
    let mut out = String::new();
    for chunk in chunks {
        if out.is_empty() {
            out.push_str(chunk);
            continue;
        }
        let tail = out.trim_end().to_owned();
        let tail_chars: Vec<char> = tail.chars().collect();
        let chunk_chars: Vec<char> = chunk.chars().collect();
        let max_k = chunk_chars.len().min(JOIN_MAX_OVERLAP);
        let mut cut: Option<usize> = None;

        for k in (JOIN_MIN_OVERLAP..=max_k).rev() {
            let head_raw: String = chunk_chars[..k].iter().collect();
            let head = head_raw.trim_end();
            let head_len = head.chars().count();
            if head_len >= JOIN_MIN_OVERLAP && tail_chars.len() >= head_len {
                let tail_suffix: String =
                    tail_chars[tail_chars.len() - head_len..].iter().collect();
                if tail_suffix == head {
                    cut = Some(head_len);
                    break;
                }
            }
        }

        out = match cut {
            Some(c) => {
                let rest: String = chunk_chars[c..].iter().collect();
                format!("{tail}{rest}")
            }
            None => format!("{tail}\n{chunk}"),
        };
    }
    out
}

/// Lowercase hex MD5 digest of `text` (`es_backend.py:142`).
pub fn content_hash(text: &str) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bytes = text.as_bytes();
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut msg = bytes.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let o = i * 4;
            *word = u32::from_le_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    hex_lower(&digest)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Generate a 32-char lowercase hex UUIDv4 (`uuid4().hex`).
pub fn uuid4_hex() -> String {
    let mut bytes = [0u8; 16];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    hex_lower(&bytes)
}

fn now_iso() -> String {
    format_iso_utc(now_unix_secs() as i64)
}

fn extract_tags(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Null => None,
                other => Some(other.to_string()),
            })
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn audit_token(value: Option<&str>) -> String {
    let Some(s) = value.filter(|s| !s.is_empty()) else {
        return "-".to_owned();
    };
    let mut sanitized = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | ':' | '/' | '-') {
            sanitized.push(c);
        } else {
            sanitized.push('?');
        }
    }
    if sanitized.chars().count() <= 64 {
        sanitized
    } else {
        let prefix: String = sanitized.chars().take(64).collect();
        format!("{prefix}...")
    }
}

fn audit_policy_deny(tool: &str, client: &str, dataset: Option<&str>) {
    eprintln!(
        "AUDIT deny tool={} client={} dataset={}",
        audit_token(Some(tool)),
        audit_token(Some(client)),
        audit_token(dataset),
    );
}

fn audit_supersede(target_id: &str, agent: &str, grant: Option<Grant>) {
    let grant_str = grant.map(Grant::as_str).unwrap_or("none");
    eprintln!("AUDIT supersede id={target_id} by={agent} grant={grant_str}");
}

// --------------------------------------------------------------------------- //
// Index definitions & startup (C-ES-1, C-ES-5)
// --------------------------------------------------------------------------- //

fn analysis_def() -> Value {
    json!({
        "analyzer": {
            "ja_en_hybrid": {
                "type": "custom",
                "tokenizer": "kuromoji_tokenizer",
                "filter": [
                    "kuromoji_baseform",
                    "kuromoji_part_of_speech",
                    "cjk_width",
                    "lowercase",
                    "kuromoji_stemmer"
                ]
            }
        }
    })
}

fn common_props(embedding_dims: usize) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert(
        "content".into(),
        json!({"type": "text", "analyzer": "ja_en_hybrid"}),
    );
    m.insert(
        "embedding".into(),
        json!({
            "type": "dense_vector",
            "dims": embedding_dims,
            "similarity": "cosine",
            "index": true,
            "index_options": {"type": "int8_hnsw"}
        }),
    );
    m.insert("memory_type".into(), json!({"type": "keyword"}));
    m.insert("tags".into(), json!({"type": "keyword"}));
    m.insert("entities".into(), json!({"type": "keyword"}));
    m.insert(
        "provenance".into(),
        json!({
            "properties": {
                "agent": {"type": "keyword"},
                "session_id": {"type": "keyword"},
                "source_class": {"type": "keyword"},
                "written_at": {"type": "date"}
            }
        }),
    );
    m.insert("superseded_by".into(), json!({"type": "keyword"}));
    m.insert("superseded_at".into(), json!({"type": "date"}));
    m.insert("use_count".into(), json!({"type": "integer"}));
    m.insert("last_used_at".into(), json!({"type": "date"}));
    m.insert("content_hash".into(), json!({"type": "keyword"}));
    m.insert("derived_from".into(), json!({"type": "keyword"}));
    m
}

fn content_index_def(embedding_dims: usize, extra: Value) -> Value {
    let mut props = common_props(embedding_dims);
    if let Value::Object(map) = extra {
        for (k, v) in map {
            props.insert(k, v);
        }
    }
    json!({
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 1,
            "analysis": analysis_def()
        },
        "mappings": {
            "properties": Value::Object(props)
        }
    })
}

/// Build the 4 content/stats index definitions (`C-ES-1`, `es_backend.py:428`).
pub fn index_definitions(config: &EsConfig) -> Vec<(String, Value)> {
    vec![
        (
            config.fact_index.clone(),
            content_index_def(
                config.embedding_dims,
                json!({"reconcile_status": {"type": "keyword"}}),
            ),
        ),
        (
            config.knowledge_index.clone(),
            content_index_def(
                config.embedding_dims,
                json!({
                    "dataset": {"type": "keyword"},
                    "doc_key": {"type": "keyword"},
                    "parent_id": {"type": "keyword"},
                    "chunk_index": {"type": "integer"}
                }),
            ),
        ),
        (
            config.episode_index.clone(),
            content_index_def(
                config.embedding_dims,
                json!({
                    "expires_at": {"type": "date"},
                    "promoted_to": {"type": "keyword"}
                }),
            ),
        ),
        (
            config.stats_index.clone(),
            json!({
                "settings": {"number_of_shards": 1, "number_of_replicas": 1},
                "mappings": {
                    "properties": {
                        "written_at": {"type": "date"},
                        "host": {"type": "keyword"},
                        "raw_backlog": {"type": "integer"},
                        "reconciled_total": {"type": "integer"},
                        "superseded_total": {"type": "integer"},
                        "promoted_total": {"type": "integer"},
                        "expired_deleted": {"type": "integer"},
                        "stats_pruned": {"type": "integer"},
                        "guard_violations": {"type": "integer"},
                        "errors": {"type": "integer"},
                        "loop_lag_ms": {"type": "float"},
                        "reconciled_this_run": {"type": "integer"},
                        "run_kind": {"type": "keyword"}
                    }
                }
            }),
        ),
    ]
}

fn es_type_token(value: Option<&Value>) -> &str {
    match value.and_then(|v| v.as_str()) {
        Some(s) if ES_TYPE_RE.is_match(s) => s,
        _ => "?",
    }
}

/// Safe ES error summary (`es_backend.py:252`): never logs raw body or reason text.
pub fn es_error_summary(resp: &EsResponse) -> String {
    let Some(err) = resp.body.get("error") else {
        return "error_type=? root_cause=? reason_len=?".to_owned();
    };
    if let Some(s) = err.as_str() {
        return format!("error_type=? root_cause=? reason_len={}", s.len());
    }
    let Some(obj) = err.as_object() else {
        return "error_type=? root_cause=? reason_len=?".to_owned();
    };
    let mut root_types: Vec<&str> = Vec::new();
    if let Some(roots) = obj.get("root_cause").and_then(|v| v.as_array()) {
        for r in roots {
            let t = es_type_token(r.get("type"));
            if !root_types.contains(&t) {
                root_types.push(t);
            }
        }
    }
    let root_joined = if root_types.is_empty() {
        "-".to_owned()
    } else {
        root_types.into_iter().take(3).collect::<Vec<_>>().join(",")
    };
    let reason_len = obj
        .get("reason")
        .and_then(|v| v.as_str())
        .map(|s| s.len().to_string())
        .unwrap_or_else(|| "?".to_owned());
    format!(
        "error_type={} root_cause={root_joined} reason_len={reason_len}",
        es_type_token(obj.get("type"))
    )
}

fn check_es_status(
    resp: EsResponse,
    method: Method,
    path: &str,
    es_user: &str,
) -> Result<EsResponse, BackendError> {
    if !resp.is_success() {
        let summary = es_error_summary(&resp);
        let clean_path = path.split('?').next().unwrap_or(path).to_owned();
        tracing::error!(
            status = resp.status,
            method = method.as_str(),
            path = %clean_path,
            es_user = %es_user,
            summary = %summary,
            "ES-ERROR"
        );
        return Err(BackendError::EsStatus {
            status: resp.status,
            method,
            path: clean_path,
            summary,
        });
    }
    Ok(resp)
}

async fn es_call<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    req: EsRequest,
) -> Result<Value, BackendError> {
    let method = req.method;
    let path = req.path.clone();
    let resp = es.call(req).await?;
    let resp = check_es_status(resp, method, &path, &config.es_user)?;
    Ok(resp.body)
}

async fn index_exists<E: EsBackend>(es: &E, name: &str) -> bool {
    let req = EsRequest::new(Method::Head, format!("/{name}"));
    matches!(es.call(req).await, Ok(r) if r.status == 200)
}

async fn alias_covers<E: EsBackend>(es: &E, alias: &str, members: &[&str]) -> bool {
    let req = EsRequest::new(Method::Get, format!("/_alias/{alias}"));
    let Ok(resp) = es.call(req).await else {
        return false;
    };
    if resp.status != 200 {
        return false;
    }
    let Some(obj) = resp.body.as_object() else {
        return false;
    };
    members.iter().all(|m| obj.contains_key(*m))
}

/// Ensure the 4 indices and `memory-all` alias exist with least-privilege 403 tolerance (`C-ES-5`).
pub async fn ensure_indices<E, F, Fut>(
    es: &E,
    config: &EsConfig,
    retries: u32,
    delay: Duration,
    mut sleep: F,
) -> Result<(), BackendError>
where
    E: EsBackend,
    F: FnMut(Duration) -> Fut,
    Fut: Future<Output = ()>,
{
    let defs = index_definitions(config);
    let members = [
        config.fact_index.as_str(),
        config.knowledge_index.as_str(),
        config.episode_index.as_str(),
    ];
    let mut last_err: Option<BackendError> = None;

    for _ in 0..retries {
        let mut attempt_err: Option<BackendError> = None;
        for (name, body) in &defs {
            let path = format!("/{name}");
            let req = EsRequest::new(Method::Put, &path).json(body.clone());
            match es.call(req).await {
                Ok(resp) if resp.status == 200 || resp.status == 201 => {}
                Ok(resp)
                    if resp.status == 400
                        && resp
                            .body
                            .to_string()
                            .contains("resource_already_exists_exception") => {}
                Ok(resp) if resp.status == 403 && index_exists(es, name).await => {}
                Ok(resp) => {
                    if let Err(e) = check_es_status(resp, Method::Put, &path, &config.es_user) {
                        attempt_err = Some(e);
                        break;
                    }
                }
                Err(e) => {
                    attempt_err = Some(BackendError::Es(e));
                    break;
                }
            }
        }

        if attempt_err.is_none() {
            let actions = json!({
                "actions": members
                    .iter()
                    .map(|idx| json!({"add": {"index": idx, "alias": config.all_alias}}))
                    .collect::<Vec<_>>()
            });
            let req = EsRequest::new(Method::Post, "/_aliases").json(actions);
            match es.call(req).await {
                Ok(resp) if resp.is_success() => return Ok(()),
                Ok(resp)
                    if resp.status == 403
                        && alias_covers(es, &config.all_alias, &members).await =>
                {
                    return Ok(());
                }
                Ok(resp) => {
                    if let Err(e) =
                        check_es_status(resp, Method::Post, "/_aliases", &config.es_user)
                    {
                        attempt_err = Some(e);
                    }
                }
                Err(e) => {
                    attempt_err = Some(BackendError::Es(e));
                }
            }
        }

        if let Some(err) = attempt_err {
            last_err = Some(err);
            sleep(delay).await;
        }
    }

    Err(last_err.unwrap_or_else(|| BackendError::Query("ensure_indices failed".to_owned())))
}

// --------------------------------------------------------------------------- //
// Filter validation (es_backend.py:169-225)
// --------------------------------------------------------------------------- //

/// Derive `(term_filterable, date_only)` field sets from the content index mappings.
pub fn filterable_fields() -> (BTreeSet<String>, BTreeSet<String>) {
    let mut term_ok = BTreeSet::new();
    let mut dates = BTreeSet::new();
    let cfg = EsConfig::default();
    for (idx, def) in index_definitions(&cfg) {
        if idx == cfg.stats_index {
            continue;
        }
        let Some(props) = def
            .get("mappings")
            .and_then(|m| m.get("properties"))
            .and_then(|p| p.as_object())
        else {
            continue;
        };
        for (name, spec) in props {
            if let Some(sub_props) = spec.get("properties").and_then(|p| p.as_object()) {
                for (sub, sub_spec) in sub_props {
                    let path = format!("{name}.{sub}");
                    if sub_spec.get("type").and_then(|t| t.as_str()) == Some("date") {
                        dates.insert(path);
                    } else {
                        term_ok.insert(path);
                    }
                }
                continue;
            }
            match spec.get("type").and_then(|t| t.as_str()) {
                Some("date") => {
                    dates.insert(name.clone());
                }
                Some("keyword" | "integer") => {
                    term_ok.insert(name.clone());
                }
                _ => {}
            }
        }
    }
    (term_ok, dates)
}

fn filter_clause(filters: Option<&Map<String, Value>>) -> Result<Vec<Value>, BackendError> {
    let Some(map) = filters else {
        return Ok(Vec::new());
    };
    if map.is_empty() {
        return Ok(Vec::new());
    }
    let (term_ok, dates) = filterable_fields();
    let allowed_list = term_ok.iter().cloned().collect::<Vec<_>>().join(", ");
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map {
        if dates.contains(k) {
            return Err(BackendError::Query(format!(
                "filter key '{k}' is a date field and only term/terms filters are supported here, so a range cannot be expressed. Filterable keys: {allowed_list}"
            )));
        }
        if !term_ok.contains(k) {
            return Err(BackendError::Query(format!(
                "unknown filter key '{k}'. Filterable keys: {allowed_list}"
            )));
        }
        if v.is_array() {
            out.push(json!({"terms": {k: v}}));
        } else {
            out.push(json!({"term": {k: v}}));
        }
    }
    Ok(out)
}

fn not_superseded() -> Value {
    json!({"bool": {"must_not": {"exists": {"field": "superseded_by"}}}})
}

// --------------------------------------------------------------------------- //
// Enrichment & embedding helpers
// --------------------------------------------------------------------------- //

async fn maybe_enrich_with_labels<C: ClaudeClient>(
    claude: Option<&C>,
    config: &EsConfig,
    chunks: &[String],
    labels: &MemoryLabels,
) -> Option<Enrichment> {
    if !config.claude_enrich {
        return None;
    }
    let client = claude?;
    let text = join_chunks(chunks);
    enrich(client, &config.enrich, &text, labels).await
}

async fn maybe_enrich<C: ClaudeClient>(
    claude: Option<&C>,
    config: &EsConfig,
    chunks: &[String],
    tags: Option<&[String]>,
    dataset: Option<&str>,
    doc_key: Option<&str>,
) -> Option<Enrichment> {
    let labels = MemoryLabels {
        tags: tags.unwrap_or(&[]).to_vec(),
        dataset: dataset.map(ToOwned::to_owned),
        doc_key: doc_key.map(ToOwned::to_owned),
    };
    maybe_enrich_with_labels(claude, config, chunks, &labels).await
}

fn embed_inputs(
    texts: &[String],
    enrichment: Option<&Enrichment>,
    config: &EsConfig,
) -> Vec<String> {
    if config.claude_enrich_embed
        && let Some(e) = enrichment
    {
        return texts
            .iter()
            .map(|t| format!("{}\n\n{t}", e.context_header))
            .collect();
    }
    texts.to_vec()
}

fn attach_enrichment(doc: &mut Map<String, Value>, enrichment: Option<&Enrichment>) {
    if let Some(e) = enrichment
        && let Ok(val) = serde_json::to_value(e)
    {
        doc.insert("enrichment".into(), val);
    }
}

// --------------------------------------------------------------------------- //
// recall (C-ES-2, C-ES-3, C-MCP-4)
// --------------------------------------------------------------------------- //

fn doc_id(id: &str, src: &Value) -> String {
    let parent_id = src.get("parent_id").and_then(|v| v.as_str());
    let source_class = src
        .get("provenance")
        .and_then(|p| p.get("source_class"))
        .and_then(|v| v.as_str());
    if parent_id == Some(MIGRATION_BUCKET_PARENT) && source_class == Some("migration") {
        return id.to_owned();
    }
    parent_id.filter(|s| !s.is_empty()).unwrap_or(id).to_owned()
}

/// Poll two futures concurrently without requiring `tokio` or `futures-util`.
async fn join2<F1: Future, F2: Future>(f1: F1, f2: F2) -> (F1::Output, F2::Output) {
    let mut f1 = pin!(f1);
    let mut f2 = pin!(f2);
    let mut out1: Option<F1::Output> = None;
    let mut out2: Option<F2::Output> = None;

    std::future::poll_fn(|cx: &mut Context<'_>| {
        if out1.is_none()
            && let Poll::Ready(v) = f1.as_mut().poll(cx)
        {
            out1 = Some(v);
        }
        if out2.is_none()
            && let Poll::Ready(v) = f2.as_mut().poll(cx)
        {
            out2 = Some(v);
        }
        if out1.is_some() && out2.is_some() {
            Poll::Ready((out1.take().unwrap(), out2.take().unwrap()))
        } else {
            Poll::Pending
        }
    })
    .await
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecallHit {
    pub id: String,
    pub doc_id: String,
    pub chunk_index: Option<i64>,
    pub dataset: Option<String>,
    pub doc_key: Option<String>,
    pub content: String,
    pub memory_type: Option<String>,
    pub score: f64,
    pub tags: Vec<String>,
    pub provenance: Value,
    pub superseded: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecallResult {
    pub hits: Vec<RecallHit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degraded: Option<String>,
}

/// Hybrid BM25 + kNN retrieval with RRF, composite scoring, and optional Claude rerank.
///
/// Runs BM25 and query embedding concurrently; skips kNN and sets `degraded = Some("bm25-only")`
/// only when `embed_query` returns `Err(EmbedError)`.
#[allow(clippy::too_many_arguments)]
pub async fn recall<E: EsBackend, M: Embedder, C: ClaudeClient>(
    es: &E,
    embedder: &M,
    claude: Option<&C>,
    config: &EsConfig,
    query: &str,
    memory_type: Option<&str>,
    top_k: usize,
    filters: Option<&Map<String, Value>>,
    include_auto: bool,
) -> Result<RecallResult, BackendError> {
    let fetch = recall_fetch(top_k);
    let index = config.index_for(memory_type);

    let mut flt = filter_clause(filters)?;
    flt.push(not_superseded());
    if !include_auto {
        flt.push(
            json!({"bool": {"must_not": {"term": {"provenance.source_class": "auto-capture"}}}}),
        );
    }

    let bm25_body = json!({
        "size": fetch,
        "query": {"bool": {"must": {"match": {"content": query}}, "filter": flt}},
    });
    let bm25_req = EsRequest::new(Method::Post, format!("/{index}/_search")).json(bm25_body);

    let (qvec_res, bm25_res) =
        join2(embed_query(embedder, query), es_call(es, config, bm25_req)).await;

    let bm25_body = bm25_res?;
    let qvec = qvec_res.ok();
    let degraded = if qvec.is_none() {
        Some(contracts::mcp::DEGRADED_BM25_ONLY.to_owned())
    } else {
        None
    };

    let bm25_hits = extract_hits(&bm25_body);
    let mut legs: Vec<Vec<(String, Value)>> = vec![bm25_hits];

    if let Some(vec) = qvec {
        let knn_body = json!({
            "size": fetch,
            "knn": {
                "field": "embedding",
                "query_vector": vec,
                "k": fetch,
                "num_candidates": 10 * fetch,
                "filter": flt,
            }
        });
        let knn_req = EsRequest::new(Method::Post, format!("/{index}/_search")).json(knn_body);
        let knn_res = es_call(es, config, knn_req).await?;
        legs.push(extract_hits(&knn_res));
    }

    let leg_ids: Vec<Vec<String>> = legs
        .iter()
        .map(|leg| leg.iter().map(|(id, _)| id.clone()).collect())
        .collect();
    let rrf = rrf_fuse(&leg_ids, RRF_K);

    let mut sources: HashMap<String, Value> = HashMap::new();
    for leg in legs {
        for (id, src) in leg {
            sources.entry(id).or_insert(src);
        }
    }

    let now = now_unix_secs();
    let mut best_order: Vec<String> = Vec::new();
    let mut best_map: HashMap<String, (String, f64, Value)> = HashMap::new();
    for (id, base) in rrf {
        let src = sources.get(&id).cloned().unwrap_or_else(|| json!({}));
        let mt = src
            .get("memory_type")
            .and_then(|v| v.as_str())
            .or(memory_type);
        let comp = composite(base, &src, now, mt);
        let key = doc_id(&id, &src);
        match best_map.get_mut(&key) {
            Some(existing) => {
                if comp > existing.1 {
                    *existing = (id, comp, src);
                }
            }
            None => {
                best_order.push(key.clone());
                best_map.insert(key, (id, comp, src));
            }
        }
    }

    let mut scored: Vec<RerankCandidate> = best_order
        .into_iter()
        .filter_map(|k| best_map.remove(&k))
        .map(|(id, score, source)| RerankCandidate { id, score, source })
        .collect();

    // Stable descending sort by composite score.
    scored.sort_by(|a, b| b.score.total_cmp(&a.score));

    if config.claude_rerank
        && let Some(client) = claude
    {
        scored = rerank_candidates(client, &config.rerank, query, scored).await;
    }

    let hits = scored
        .into_iter()
        .take(top_k)
        .map(|c| {
            let src = &c.source;
            let did = doc_id(&c.id, src);
            let tags = extract_tags(src.get("tags"));
            RecallHit {
                id: c.id,
                doc_id: did,
                chunk_index: src.get("chunk_index").and_then(|v| v.as_i64()),
                dataset: src
                    .get("dataset")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned),
                doc_key: src
                    .get("doc_key")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned),
                content: src
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                memory_type: src
                    .get("memory_type")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned),
                score: c.score,
                tags,
                provenance: src.get("provenance").cloned().unwrap_or_else(|| json!({})),
                superseded: false,
            }
        })
        .collect();

    Ok(RecallResult { hits, degraded })
}

fn extract_hits(res: &Value) -> Vec<(String, Value)> {
    res.get("hits")
        .and_then(|h| h.get("hits"))
        .and_then(|h| h.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|h| {
                    let id = h.get("_id")?.as_str()?.to_owned();
                    let src = h.get("_source").cloned().unwrap_or_else(|| json!({}));
                    Some((id, src))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Fire-and-forget `use_count` + `last_used_at` bump for top-3 recall hits (`C-ES-2`, `es_backend.py:1321`).
pub async fn bump_use_counts<E: EsBackend>(es: &E, config: &EsConfig, ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    let body = json!({
        "query": {"ids": {"values": ids}},
        "script": {
            "lang": "painless",
            "source": "if (ctx._source.use_count == null) { ctx._source.use_count = 1 } else { ctx._source.use_count += 1 } ctx._source.last_used_at = params.now;",
            "params": {"now": now_iso()},
        }
    });
    let req = EsRequest::new(
        Method::Post,
        format!("/{}/_update_by_query", config.all_alias),
    )
    .query("conflicts", "proceed")
    .json(body);
    let _ = es_call(es, config, req).await;
}

// --------------------------------------------------------------------------- //
// Write operations: remember_fact, ingest_document, append_episode
// --------------------------------------------------------------------------- //

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberFactResult {
    pub action: String,
    pub id: String,
    pub routed_type: String,
    pub reconcile_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags_added: Option<Vec<String>>,
}

async fn union_tags<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    index: &str,
    doc_id: &str,
    tags: &[String],
) -> Result<(), BackendError> {
    if tags.is_empty() {
        return Ok(());
    }
    let req = EsRequest::new(Method::Post, format!("/{index}/_update/{doc_id}"))
        .query("refresh", "wait_for")
        .query("retry_on_conflict", "3")
        .json(json!({
            "script": {
                "lang": "painless",
                "source": TAG_UNION_SCRIPT,
                "params": {"tags": tags},
            }
        }));
    es_call(es, config, req).await?;
    Ok(())
}

/// Deduplicate by `content_hash` on `memory-fact` (unioning new tags), else embed and index (`es_backend.py:715`).
pub async fn remember_fact<E: EsBackend, M: Embedder, C: ClaudeClient>(
    es: &E,
    embedder: &M,
    claude: Option<&C>,
    config: &EsConfig,
    content: &str,
    tags: Option<&[String]>,
    provenance: Map<String, Value>,
) -> Result<RememberFactResult, BackendError> {
    let h = content_hash(content);
    let search_body = json!({
        "size": 1,
        "_source": ["reconcile_status", "tags"],
        "query": {
            "bool": {
                "must": [{"term": {"content_hash": h}}],
                "must_not": [{"exists": {"field": "superseded_by"}}]
            }
        }
    });
    let search_req =
        EsRequest::new(Method::Post, format!("/{}/_search", config.fact_index)).json(search_body);
    let res = es_call(es, config, search_req).await?;
    let hits = extract_hits(&res);
    if let Some((existing_id, src)) = hits.into_iter().next() {
        let have: HashSet<String> = extract_tags(src.get("tags")).into_iter().collect();
        let mut seen = HashSet::new();
        let mut missing = Vec::new();
        for t in tags.unwrap_or(&[]) {
            if !have.contains(t) && seen.insert(t.clone()) {
                missing.push(t.clone());
            }
        }
        let reconcile_status = src
            .get("reconcile_status")
            .and_then(|v| v.as_str())
            .unwrap_or("raw")
            .to_owned();
        if !missing.is_empty() {
            union_tags(es, config, &config.fact_index, &existing_id, &missing).await?;
        }
        return Ok(RememberFactResult {
            action: "noop".to_owned(),
            id: existing_id,
            routed_type: "fact".to_owned(),
            reconcile_status,
            tags_added: if missing.is_empty() {
                None
            } else {
                Some(missing)
            },
        });
    }

    let chunks = [content.to_owned()];
    let enrichment = maybe_enrich(claude, config, &chunks, tags, None, None).await;
    let emb_inputs = embed_inputs(&chunks, enrichment.as_ref(), config);
    let mut vecs = embed_documents(embedder, &emb_inputs).await?;
    let vec = vecs
        .pop()
        .ok_or_else(|| EmbedError("missing vector for fact".to_owned()))?;

    let mut prov = provenance;
    prov.entry("written_at".to_owned())
        .or_insert_with(|| Value::String(now_iso()));

    let mut doc = Map::new();
    doc.insert("content".into(), json!(content));
    doc.insert("embedding".into(), json!(vec));
    doc.insert("memory_type".into(), json!("fact"));
    doc.insert("tags".into(), json!(tags.unwrap_or(&[])));
    doc.insert("entities".into(), json!([]));
    doc.insert("provenance".into(), Value::Object(prov));
    doc.insert("use_count".into(), json!(0));
    doc.insert("content_hash".into(), json!(h));
    doc.insert("reconcile_status".into(), json!("raw"));
    attach_enrichment(&mut doc, enrichment.as_ref());

    let req = EsRequest::new(Method::Post, format!("/{}/_doc", config.fact_index))
        .query("refresh", "wait_for")
        .json(Value::Object(doc));
    let created = es_call(es, config, req).await?;
    let id = created
        .get("_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    Ok(RememberFactResult {
        action: "added".to_owned(),
        id,
        routed_type: "fact".to_owned(),
        reconcile_status: "raw".to_owned(),
        tags_added: None,
    })
}

/// Plan produced by [`plan_ingest`] so `S-A3` can spawn >40-chunk jobs cleanly.
#[derive(Clone, Debug)]
pub enum IngestPlan {
    Empty,
    Inline {
        doc_key: String,
        new_doc_id: String,
        chunks: Vec<String>,
    },
    Background {
        job_id: String,
        doc_key: String,
        new_doc_id: String,
        chunks: Vec<String>,
    },
}

/// Decide inline vs background ingest (`INGEST_JOB_THRESHOLD = 40`, `es_backend.py:787`).
pub fn plan_ingest(document: &str, doc_key: Option<&str>, background: bool) -> IngestPlan {
    let key = doc_key
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| content_hash(document));
    let chunks = chunk_text(document, CHUNK_SIZE, CHUNK_OVERLAP);
    if chunks.is_empty() {
        return IngestPlan::Empty;
    }
    let new_doc_id = uuid4_hex();
    if background && chunks.len() > INGEST_JOB_THRESHOLD {
        IngestPlan::Background {
            job_id: uuid4_hex(),
            doc_key: key,
            new_doc_id,
            chunks,
        }
    } else {
        IngestPlan::Inline {
            doc_key: key,
            new_doc_id,
            chunks,
        }
    }
}

async fn prior_doc_tags<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    dataset: &str,
    doc_key: &str,
) -> Result<Vec<String>, BackendError> {
    let body = json!({
        "size": 1,
        "_source": ["tags"],
        "sort": [{"chunk_index": {"order": "asc"}}],
        "query": {
            "bool": {
                "must": [{"term": {"dataset": dataset}}, {"term": {"doc_key": doc_key}}],
                "must_not": [{"exists": {"field": "superseded_by"}}]
            }
        }
    });
    let req =
        EsRequest::new(Method::Post, format!("/{}/_search", config.knowledge_index)).json(body);
    let res = es_call(es, config, req).await?;
    let hits = extract_hits(&res);
    Ok(hits
        .into_iter()
        .next()
        .map(|(_, src)| extract_tags(src.get("tags")))
        .unwrap_or_default())
}

async fn bulk_index<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    index: &str,
    docs: &[Value],
) -> Result<usize, BackendError> {
    if docs.is_empty() {
        return Ok(0);
    }
    let mut ndjson = String::new();
    for doc in docs {
        let meta = json!({"index": {"_index": index}});
        ndjson.push_str(&meta.to_string());
        ndjson.push('\n');
        ndjson.push_str(&doc.to_string());
        ndjson.push('\n');
    }
    let req = EsRequest::new(Method::Post, "/_bulk")
        .query("refresh", "true")
        .ndjson(ndjson);
    let res = es_call(es, config, req).await?;
    if res.get("errors").and_then(|v| v.as_bool()) == Some(true) {
        let err_count = res
            .get("items")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter(|i| i.get("index").and_then(|x| x.get("error")).is_some())
                    .count()
            })
            .unwrap_or(0);
        return Err(BackendError::Bulk(format!(
            "bulk index had {err_count} errors"
        )));
    }
    Ok(docs.len())
}

async fn supersede_prior_doc<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    dataset: &Value,
    doc_key: &Value,
    new_doc_id: &str,
    now: &str,
) -> Result<u64, BackendError> {
    let body = json!({
        "query": {
            "bool": {
                "must": [{"term": {"dataset": dataset}}, {"term": {"doc_key": doc_key}}],
                "must_not": [
                    {"exists": {"field": "superseded_by"}},
                    {"term": {"parent_id": new_doc_id}}
                ]
            }
        },
        "script": {
            "lang": "painless",
            "source": SUPERSEDE_SCRIPT,
            "params": {"sb": new_doc_id, "at": now}
        }
    });
    let req = EsRequest::new(
        Method::Post,
        format!("/{}/_update_by_query", config.knowledge_index),
    )
    .query("refresh", "true")
    .query("conflicts", "proceed")
    .json(body);
    let res = es_call(es, config, req).await?;
    Ok(res.get("updated").and_then(|v| v.as_u64()).unwrap_or(0))
}

/// Execute chunk embedding, bulk indexing, and prior-version supersession (`es_backend.py:843`).
#[allow(clippy::too_many_arguments)]
pub async fn ingest_chunks<E: EsBackend, M: Embedder, C: ClaudeClient>(
    es: &E,
    embedder: &M,
    claude: Option<&C>,
    config: &EsConfig,
    chunks: &[String],
    dataset: &str,
    doc_key: &str,
    new_doc_id: &str,
    provenance: Map<String, Value>,
    derived_from: Option<&[String]>,
    tags: Option<&[String]>,
) -> Result<usize, BackendError> {
    ingest_chunks_with_values(
        es,
        embedder,
        claude,
        config,
        chunks,
        &Value::String(dataset.to_owned()),
        &Value::String(doc_key.to_owned()),
        new_doc_id,
        provenance,
        derived_from,
        tags,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn ingest_chunks_with_values<E: EsBackend, M: Embedder, C: ClaudeClient>(
    es: &E,
    embedder: &M,
    claude: Option<&C>,
    config: &EsConfig,
    chunks: &[String],
    dataset: &Value,
    doc_key: &Value,
    new_doc_id: &str,
    provenance: Map<String, Value>,
    derived_from: Option<&[String]>,
    tags: Option<&[String]>,
    labels_override: Option<&MemoryLabels>,
) -> Result<usize, BackendError> {
    let resolved_tags: Vec<String> = match tags {
        Some(t) => t.to_vec(),
        None => {
            let ds_str = dataset.as_str().unwrap_or("");
            let dk_str = doc_key.as_str().unwrap_or("");
            prior_doc_tags(es, config, ds_str, dk_str).await?
        }
    };
    let enrichment = match labels_override {
        Some(lbl) => maybe_enrich_with_labels(claude, config, chunks, lbl).await,
        None => {
            maybe_enrich(
                claude,
                config,
                chunks,
                Some(&resolved_tags),
                dataset.as_str(),
                doc_key.as_str(),
            )
            .await
        }
    };
    let emb_inputs = embed_inputs(chunks, enrichment.as_ref(), config);
    let vecs = embed_documents(embedder, &emb_inputs).await?;
    if vecs.len() != chunks.len() {
        return Err(BackendError::Embed(EmbedError(format!(
            "chunk vector count mismatch: {} vs {}",
            vecs.len(),
            chunks.len()
        ))));
    }

    let mut prov = provenance;
    prov.entry("written_at".to_owned())
        .or_insert_with(|| Value::String(now_iso()));
    let prov_val = Value::Object(prov);

    let mut docs = Vec::with_capacity(chunks.len());
    for (i, (chunk, vec)) in chunks.iter().zip(vecs).enumerate() {
        let mut doc = Map::new();
        doc.insert("content".into(), json!(chunk));
        doc.insert("embedding".into(), json!(vec));
        doc.insert("memory_type".into(), json!("knowledge"));
        doc.insert("tags".into(), json!(resolved_tags));
        doc.insert("entities".into(), json!([]));
        doc.insert("provenance".into(), prov_val.clone());
        doc.insert("use_count".into(), json!(0));
        doc.insert("content_hash".into(), json!(content_hash(chunk)));
        doc.insert("dataset".into(), dataset.clone());
        doc.insert("doc_key".into(), doc_key.clone());
        doc.insert("parent_id".into(), json!(new_doc_id));
        doc.insert("chunk_index".into(), json!(i));
        if let Some(df) = derived_from
            && !df.is_empty()
        {
            doc.insert("derived_from".into(), json!(df));
        }
        attach_enrichment(&mut doc, enrichment.as_ref());
        docs.push(Value::Object(doc));
    }

    bulk_index(es, config, &config.knowledge_index, &docs).await?;
    let now = now_iso();
    supersede_prior_doc(es, config, dataset, doc_key, new_doc_id, &now).await?;
    Ok(docs.len())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppendEpisodeResult {
    pub action: String,
    pub id: String,
    pub routed_type: String,
}

/// Embed and append an episode with `EPISODE_TTL_DAYS` (`es_backend.py:921`).
pub async fn append_episode<E: EsBackend, M: Embedder, C: ClaudeClient>(
    es: &E,
    embedder: &M,
    claude: Option<&C>,
    config: &EsConfig,
    content: &str,
    tags: Option<&[String]>,
    provenance: Map<String, Value>,
) -> Result<AppendEpisodeResult, BackendError> {
    let chunks = [content.to_owned()];
    let enrichment = maybe_enrich(claude, config, &chunks, tags, None, None).await;
    let emb_inputs = embed_inputs(&chunks, enrichment.as_ref(), config);
    let mut vecs = embed_documents(embedder, &emb_inputs).await?;
    let vec = vecs
        .pop()
        .ok_or_else(|| EmbedError("missing vector for episode".to_owned()))?;

    let now_secs = now_unix_secs() as i64;
    let now_str = format_iso_utc(now_secs);
    let expires_str = format_iso_utc(now_secs + EPISODE_TTL_DAYS * 86_400);

    let mut prov = provenance;
    prov.entry("written_at".to_owned())
        .or_insert_with(|| Value::String(now_str));

    let mut doc = Map::new();
    doc.insert("content".into(), json!(content));
    doc.insert("embedding".into(), json!(vec));
    doc.insert("memory_type".into(), json!("episode"));
    doc.insert("tags".into(), json!(tags.unwrap_or(&[])));
    doc.insert("entities".into(), json!([]));
    doc.insert("provenance".into(), Value::Object(prov));
    doc.insert("use_count".into(), json!(0));
    doc.insert("content_hash".into(), json!(content_hash(content)));
    doc.insert("expires_at".into(), json!(expires_str));
    attach_enrichment(&mut doc, enrichment.as_ref());

    let req = EsRequest::new(Method::Post, format!("/{}/_doc", config.episode_index))
        .query("refresh", "wait_for")
        .json(Value::Object(doc));
    let created = es_call(es, config, req).await?;
    let id = created
        .get("_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    Ok(AppendEpisodeResult {
        action: "added".to_owned(),
        id,
        routed_type: "episode".to_owned(),
    })
}

// --------------------------------------------------------------------------- //
// Target resolution, supersede, revise, get, browse, stats
// --------------------------------------------------------------------------- //

struct ResolvedHit {
    index: String,
    source: Value,
}

async fn get_by_id_any<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    doc_id: &str,
) -> Result<Option<ResolvedHit>, BackendError> {
    let req = EsRequest::new(Method::Post, format!("/{}/_search", config.all_alias))
        .json(json!({"size": 1, "query": {"ids": {"values": [doc_id]}}}));
    let res = es_call(es, config, req).await?;
    if let Some(hit) = res
        .get("hits")
        .and_then(|h| h.get("hits"))
        .and_then(|a| a.as_array())
        .and_then(|a| a.first())
    {
        return Ok(Some(ResolvedHit {
            index: hit
                .get("_index")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            source: hit.get("_source").cloned().unwrap_or_else(|| json!({})),
        }));
    }

    let fallback_req = EsRequest::new(Method::Post, format!("/{}/_search", config.knowledge_index))
        .json(json!({
            "size": 1,
            "sort": [{"chunk_index": "asc"}],
            "query": {"term": {"parent_id": doc_id}}
        }));
    let res2 = es_call(es, config, fallback_req).await?;
    Ok(res2
        .get("hits")
        .and_then(|h| h.get("hits"))
        .and_then(|a| a.as_array())
        .and_then(|a| a.first())
        .map(|hit| ResolvedHit {
            index: hit
                .get("_index")
                .and_then(|v| v.as_str())
                .unwrap_or(&config.knowledge_index)
                .to_owned(),
            source: hit.get("_source").cloned().unwrap_or_else(|| json!({})),
        }))
}

async fn supersede_parent<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    parent_id: &str,
    sb_value: &str,
    now: &str,
) -> Result<u64, BackendError> {
    let body = json!({
        "query": {
            "bool": {
                "must": [{"term": {"parent_id": parent_id}}],
                "must_not": [{"exists": {"field": "superseded_by"}}]
            }
        },
        "script": {
            "lang": "painless",
            "source": SUPERSEDE_SCRIPT,
            "params": {"sb": sb_value, "at": now}
        }
    });
    let req = EsRequest::new(
        Method::Post,
        format!("/{}/_update_by_query", config.knowledge_index),
    )
    .query("refresh", "true")
    .query("conflicts", "proceed")
    .json(body);
    let res = es_call(es, config, req).await?;
    Ok(res.get("updated").and_then(|v| v.as_u64()).unwrap_or(0))
}

async fn mark_superseded<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    index: &str,
    doc_id: &str,
    sb_value: &str,
    now: &str,
) -> Result<(), BackendError> {
    let req = EsRequest::new(Method::Post, format!("/{index}/_update/{doc_id}"))
        .query("refresh", "true")
        .json(json!({"doc": {"superseded_by": sb_value, "superseded_at": now}}));
    es_call(es, config, req).await?;
    Ok(())
}

/// Logical delete (`forget`, `es_backend.py:1022`).
#[allow(clippy::too_many_arguments)]
pub async fn supersede<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    id: Option<&str>,
    dataset: Option<&str>,
    doc_key: Option<&str>,
    grant: Option<Grant>,
    agent: &str,
    allowed_datasets: Option<&HashSet<String>>,
) -> Result<u64, BackendError> {
    let now = now_iso();

    if let Some(doc_id) = id.filter(|s| !s.is_empty()) {
        let Some(hit) = get_by_id_any(es, config, doc_id).await? else {
            return Ok(0);
        };
        if let Some(allowed) = allowed_datasets {
            let target_ds = hit.source.get("dataset").and_then(|v| v.as_str());
            if hit.index != config.knowledge_index
                || !target_ds.is_some_and(|ds| allowed.contains(ds))
            {
                audit_policy_deny("forget", agent, target_ds);
                return Err(BackendError::PolicyDenied);
            }
        }
        let prov = hit.source.get("provenance");
        let target_sc = prov
            .and_then(|p| p.get("source_class"))
            .and_then(|v| v.as_str());
        let target_agent = prov.and_then(|p| p.get("agent")).and_then(|v| v.as_str());
        if !authorize_supersede(grant, agent, target_sc, target_agent) {
            let grant_str = grant.map(Grant::as_str).unwrap_or("none");
            return Err(BackendError::Authz(format!(
                "grant={grant_str} agent={agent} not permitted to forget id={doc_id}"
            )));
        }

        let count = if hit.index == config.knowledge_index {
            if let Some(parent_id) = hit
                .source
                .get("parent_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                supersede_parent(es, config, parent_id, FORGET_SENTINEL, &now).await?
            } else {
                mark_superseded(es, config, &hit.index, doc_id, FORGET_SENTINEL, &now).await?;
                1
            }
        } else {
            mark_superseded(es, config, &hit.index, doc_id, FORGET_SENTINEL, &now).await?;
            1
        };
        audit_supersede(doc_id, agent, grant);
        return Ok(count);
    }

    if let (Some(ds), Some(dk)) = (
        dataset.filter(|s| !s.is_empty()),
        doc_key.filter(|s| !s.is_empty()),
    ) {
        if let Some(allowed) = allowed_datasets
            && !allowed.contains(ds)
        {
            audit_policy_deny("forget", agent, Some(ds));
            return Err(BackendError::PolicyDenied);
        }
        if grant.is_none() {
            audit_policy_deny("forget", agent, Some(ds));
            return Err(BackendError::PolicyDenied);
        }
        let mut must = vec![
            json!({"term": {"dataset": ds}}),
            json!({"term": {"doc_key": dk}}),
        ];
        if grant == Some(Grant::ClientCredentials) {
            must.push(json!({"term": {"provenance.agent": agent}}));
        }
        let mut must_not = vec![json!({"exists": {"field": "superseded_by"}})];
        if grant != Some(Grant::AuthorizationCode) {
            // C-MCP-8: for any grant other than authorization_code, check size=1 for any
            // user-stated match (avoiding >2000-chunk fail-open) and also guard _update_by_query.
            let mut check_must = must.clone();
            check_must.push(json!({"term": {"provenance.source_class": "user-stated"}}));
            let check_body = json!({
                "size": 1,
                "_source": false,
                "query": {
                    "bool": {
                        "must": check_must,
                        "must_not": [{"exists": {"field": "superseded_by"}}]
                    }
                }
            });
            let check_req =
                EsRequest::new(Method::Post, format!("/{}/_search", config.knowledge_index))
                    .json(check_body);
            let check_res = es_call(es, config, check_req).await?;
            if !extract_hits(&check_res).is_empty() {
                audit_policy_deny("forget", agent, Some(ds));
                return Err(BackendError::PolicyDenied);
            }
            must_not.push(json!({"term": {"provenance.source_class": "user-stated"}}));
        }

        let body = json!({
            "query": {
                "bool": {
                    "must": must,
                    "must_not": must_not
                }
            },
            "script": {
                "lang": "painless",
                "source": SUPERSEDE_SCRIPT,
                "params": {"sb": FORGET_SENTINEL, "at": now}
            }
        });
        let req = EsRequest::new(
            Method::Post,
            format!("/{}/_update_by_query", config.knowledge_index),
        )
        .query("refresh", "true")
        .query("conflicts", "proceed")
        .json(body);
        let res = es_call(es, config, req).await?;
        audit_supersede(&format!("dataset={ds},doc_key={dk}"), agent, grant);
        return Ok(res.get("updated").and_then(|v| v.as_u64()).unwrap_or(0));
    }

    Ok(0)
}

/// Supersede an existing memory and write its replacement (`revise`, `es_backend.py:1089`).
#[allow(clippy::too_many_arguments)]
pub async fn revise<E: EsBackend, M: Embedder, C: ClaudeClient>(
    es: &E,
    embedder: &M,
    claude: Option<&C>,
    config: &EsConfig,
    id: &str,
    content: &str,
    provenance: Map<String, Value>,
    grant: Option<Grant>,
    agent: &str,
) -> Result<String, BackendError> {
    let Some(hit) = get_by_id_any(es, config, id).await? else {
        return Err(BackendError::NotFound(format!("id {id} not found")));
    };
    let prov_old = hit.source.get("provenance");
    let target_sc = prov_old
        .and_then(|p| p.get("source_class"))
        .and_then(|v| v.as_str());
    let target_agent = prov_old
        .and_then(|p| p.get("agent"))
        .and_then(|v| v.as_str());
    if !authorize_supersede(grant, agent, target_sc, target_agent) {
        let grant_str = grant.map(Grant::as_str).unwrap_or("none");
        return Err(BackendError::Authz(format!(
            "grant={grant_str} agent={agent} not permitted to revise id={id}"
        )));
    }

    let now = now_iso();
    let mut prov = provenance;
    prov.entry("written_at".to_owned())
        .or_insert_with(|| Value::String(now.clone()));

    let old_tags: Vec<String> = extract_tags(hit.source.get("tags"));

    if hit.index == config.knowledge_index {
        let dataset = hit
            .source
            .get("dataset")
            .cloned()
            .unwrap_or_else(|| json!("notes"));
        let doc_key = match hit.source.get("doc_key") {
            Some(Value::String(s)) if !s.is_empty() => Value::String(s.clone()),
            Some(v) if !v.is_string() && !v.is_null() => v.clone(),
            _ => Value::String(content_hash(content)),
        };
        let labels = MemoryLabels::from_source(&hit.source);
        let new_doc_id = uuid4_hex();
        let chunks = chunk_text(content, CHUNK_SIZE, CHUNK_OVERLAP);
        let derived = [id.to_owned()];
        ingest_chunks_with_values(
            es,
            embedder,
            claude,
            config,
            &chunks,
            &dataset,
            &doc_key,
            &new_doc_id,
            prov,
            Some(&derived),
            Some(&old_tags),
            Some(&labels),
        )
        .await?;
        if let Some(old_parent) = hit
            .source
            .get("parent_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            supersede_parent(es, config, old_parent, &new_doc_id, &now).await?;
        } else {
            mark_superseded(es, config, &hit.index, id, &new_doc_id, &now).await?;
        }
        audit_supersede(id, agent, grant);
        return Ok(new_doc_id);
    }

    let chunks = [content.to_owned()];
    let enrichment = maybe_enrich(claude, config, &chunks, Some(&old_tags), None, None).await;
    let emb_inputs = embed_inputs(&chunks, enrichment.as_ref(), config);
    let mut vecs = embed_documents(embedder, &emb_inputs).await?;
    let vec = vecs
        .pop()
        .ok_or_else(|| EmbedError("missing vector for revise".to_owned()))?;

    let memory_type = hit
        .source
        .get("memory_type")
        .and_then(|v| v.as_str())
        .unwrap_or("fact");
    let mut doc = Map::new();
    doc.insert("content".into(), json!(content));
    doc.insert("embedding".into(), json!(vec));
    doc.insert("memory_type".into(), json!(memory_type));
    doc.insert("tags".into(), json!(old_tags));
    doc.insert(
        "entities".into(),
        hit.source
            .get("entities")
            .cloned()
            .unwrap_or_else(|| json!([])),
    );
    doc.insert("provenance".into(), Value::Object(prov));
    doc.insert("use_count".into(), json!(0));
    doc.insert("content_hash".into(), json!(content_hash(content)));
    doc.insert("derived_from".into(), json!([id]));
    if memory_type == "fact" {
        doc.insert("reconcile_status".into(), json!("raw"));
    }
    if memory_type == "episode"
        && let Some(exp) = hit.source.get("expires_at")
        && !exp.is_null()
    {
        doc.insert("expires_at".into(), exp.clone());
    }
    attach_enrichment(&mut doc, enrichment.as_ref());

    let req = EsRequest::new(Method::Post, format!("/{}/_doc", hit.index))
        .query("refresh", "wait_for")
        .json(Value::Object(doc));
    let created = es_call(es, config, req).await?;
    let new_id = created
        .get("_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    mark_superseded(es, config, &hit.index, id, &new_id, &now).await?;
    audit_supersede(id, agent, grant);
    Ok(new_id)
}

fn strip_embedding(src: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(obj) = src.as_object() {
        for (k, v) in obj {
            if k != "embedding" {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    out
}

async fn document_chunks<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    parent_id: &str,
) -> Result<Vec<Value>, BackendError> {
    let body = json!({
        "size": DOC_CHUNK_FETCH_LIMIT,
        "sort": [{"chunk_index": "asc"}],
        "_source": {"excludes": ["embedding"]},
        "query": {"term": {"parent_id": parent_id}}
    });
    let req =
        EsRequest::new(Method::Post, format!("/{}/_search", config.knowledge_index)).json(body);
    let res = es_call(es, config, req).await?;
    Ok(extract_hits(&res).into_iter().map(|(_, s)| s).collect())
}

async fn resolve_chain<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    id: &str,
    source: &Value,
) -> Result<Vec<Value>, BackendError> {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    seen.insert(id.to_owned());
    let mut cur = source.clone();
    for _ in 0..50 {
        let Some(sb) = cur
            .get("superseded_by")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && *s != FORGET_SENTINEL && !seen.contains(*s))
            .map(ToOwned::to_owned)
        else {
            break;
        };
        let Some(nxt) = get_by_id_any(es, config, &sb).await? else {
            break;
        };
        seen.insert(sb.clone());
        let mut entry = strip_embedding(&nxt.source);
        entry.insert("id".into(), Value::String(sb));
        chain.push(Value::Object(entry));
        cur = nxt.source;
    }
    Ok(chain)
}

/// Fetch full `_source` (without `embedding`) and optional supersede chain (`es_backend.py:1152`).
pub async fn get_with_chain<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    id: &str,
    include_chain: bool,
) -> Result<Value, BackendError> {
    let Some(hit) = get_by_id_any(es, config, id).await? else {
        return Err(BackendError::NotFound(format!("id {id} not found")));
    };
    let mut out = strip_embedding(&hit.source);
    out.insert("id".into(), Value::String(id.to_owned()));
    if out.get("parent_id").and_then(|v| v.as_str()) == Some(id) {
        let chunks = document_chunks(es, config, id).await?;
        if !chunks.is_empty() {
            let texts: Vec<String> = chunks
                .iter()
                .map(|c| {
                    c.get("content")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned()
                })
                .collect();
            out.insert("content".into(), Value::String(join_chunks(&texts)));
            out.insert("chunk_count".into(), json!(chunks.len()));
        }
    }
    let chain = if include_chain {
        resolve_chain(es, config, id, &hit.source).await?
    } else {
        Vec::new()
    };
    out.insert("chain".into(), Value::Array(chain));
    Ok(Value::Object(out))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BrowseResult {
    pub items: Vec<Value>,
    pub total: u64,
    pub truncated: bool,
    pub total_is_lower_bound: bool,
}

/// List non-superseded memories with total count (`es_backend.py:1234`).
pub async fn browse<E: EsBackend>(
    es: &E,
    config: &EsConfig,
    memory_type: Option<&str>,
    filters: Option<&Map<String, Value>>,
    sort: &str,
    limit: usize,
) -> Result<BrowseResult, BackendError> {
    if !(1..=BROWSE_MAX_LIMIT).contains(&limit) {
        return Err(BackendError::Query(format!(
            "limit must be an int in 1..{BROWSE_MAX_LIMIT}, got {limit}"
        )));
    }
    let index = config.index_for(memory_type);
    let mut flt = filter_clause(filters)?;
    flt.push(not_superseded());

    let (raw_field, direction) = match sort.split_once(':') {
        Some((f, d)) => (f, if d.is_empty() { "desc" } else { d }),
        None => (sort, "desc"),
    };
    let field = if raw_field == "written_at" {
        "provenance.written_at"
    } else {
        raw_field
    };
    let body = json!({
        "size": limit,
        "query": {"bool": {"filter": flt}},
        "sort": [{field: {"order": direction}}]
    });
    let req = EsRequest::new(Method::Post, format!("/{index}/_search")).json(body);
    let res = es_call(es, config, req).await?;

    let hits = extract_hits(&res);
    let items: Vec<Value> = hits
        .into_iter()
        .map(|(id, src)| {
            let mut m = strip_embedding(&src);
            m.insert("id".into(), Value::String(id));
            Value::Object(m)
        })
        .collect();

    let total_obj = res.get("hits").and_then(|h| h.get("total"));
    let total = total_obj
        .and_then(|t| t.get("value"))
        .and_then(|v| v.as_u64())
        .unwrap_or(items.len() as u64);
    let relation = total_obj
        .and_then(|t| t.get("relation"))
        .and_then(|v| v.as_str())
        .unwrap_or("eq");

    Ok(BrowseResult {
        truncated: total > items.len() as u64,
        total,
        items,
        total_is_lower_bound: relation != "eq",
    })
}

/// Per-type counts, raw-fact backlog, latest keeper stats (`es_backend.py:1280`).
pub async fn stats<E: EsBackend>(es: &E, config: &EsConfig, ingest_jobs: Vec<Value>) -> Value {
    let mut counts = Map::new();
    for (label, idx) in [
        ("fact", config.fact_index.as_str()),
        ("knowledge", config.knowledge_index.as_str()),
        ("episode", config.episode_index.as_str()),
    ] {
        let req = EsRequest::new(Method::Get, format!("/{idx}/_count"));
        let count = es_call(es, config, req)
            .await
            .ok()
            .and_then(|v| v.get("count").and_then(|c| c.as_u64()))
            .unwrap_or(0);
        counts.insert(label.into(), json!(count));
    }

    let raw_req =
        EsRequest::new(Method::Post, format!("/{}/_count", config.fact_index)).json(json!({
            "query": {
                "bool": {
                    "must": [{"term": {"reconcile_status": "raw"}}],
                    "must_not": [{"exists": {"field": "superseded_by"}}]
                }
            }
        }));
    let raw_backlog = es_call(es, config, raw_req)
        .await
        .ok()
        .and_then(|v| v.get("count").and_then(|c| c.as_u64()))
        .unwrap_or(0);

    let mut keeper = Map::new();
    for run_kind in ["reconcile", "consolidate"] {
        let req =
            EsRequest::new(Method::Post, format!("/{}/_search", config.stats_index)).json(json!({
                "size": 1,
                "query": {"term": {"run_kind": run_kind}},
                "sort": [{"written_at": {"order": "desc"}}]
            }));
        if let Ok(res) = es_call(es, config, req).await
            && let Some((_, src)) = extract_hits(&res).into_iter().next()
        {
            keeper.insert(run_kind.into(), src);
        }
    }

    json!({
        "counts": Value::Object(counts),
        "raw_backlog": raw_backlog,
        "keeper": Value::Object(keeper),
        "ingest_jobs": ingest_jobs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rerank::ClaudeRequest;
    use crate::{Embedder, EsBody, InputType};
    use std::collections::VecDeque;
    use std::pin::pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    fn now<F: Future>(f: F) -> F::Output {
        let mut f = pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("future not ready"),
        }
    }

    struct QueueEs {
        calls: Mutex<Vec<EsRequest>>,
        replies: Mutex<VecDeque<Result<EsResponse, EsError>>>,
    }

    impl QueueEs {
        fn new(replies: Vec<Result<EsResponse, EsError>>) -> Self {
            QueueEs {
                calls: Mutex::new(Vec::new()),
                replies: Mutex::new(replies.into()),
            }
        }
    }

    impl EsBackend for QueueEs {
        async fn call(&self, request: EsRequest) -> Result<EsResponse, EsError> {
            self.calls.lock().unwrap().push(request);
            self.replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected ES call")
        }
    }

    struct StubEmbedder {
        fail: bool,
        inputs_seen: Mutex<Vec<(Vec<String>, InputType)>>,
    }

    impl StubEmbedder {
        fn ok() -> Self {
            StubEmbedder {
                fail: false,
                inputs_seen: Mutex::new(Vec::new()),
            }
        }

        fn failing() -> Self {
            StubEmbedder {
                fail: true,
                inputs_seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl Embedder for StubEmbedder {
        fn dimensions(&self) -> usize {
            3
        }

        async fn embed_batch(
            &self,
            inputs: &[String],
            input_type: InputType,
        ) -> Result<Vec<Vec<f32>>, EmbedError> {
            self.inputs_seen
                .lock()
                .unwrap()
                .push((inputs.to_vec(), input_type));
            if self.fail {
                return Err(EmbedError("down".to_owned()));
            }
            Ok(inputs.iter().map(|_| vec![0.1, 0.2, 0.3]).collect())
        }
    }

    struct StubClaude(Result<Value, crate::rerank::ClaudeError>);

    impl ClaudeClient for StubClaude {
        async fn ask(
            &self,
            _request: ClaudeRequest<'_>,
        ) -> Result<Value, crate::rerank::ClaudeError> {
            self.0.clone()
        }
    }

    fn ok_resp(body: Value) -> Result<EsResponse, EsError> {
        Ok(EsResponse { status: 200, body })
    }

    #[test]
    fn md5_and_chunk_join_roundtrip() {
        assert_eq!(content_hash(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(content_hash("abc"), "900150983cd24fb0d6963f7d28e17f72");

        let para = "日本語のテスト段落です。".repeat(80);
        let doc = format!("{para}\n\n{para}");
        let chunks = chunk_text(&doc, CHUNK_SIZE, CHUNK_OVERLAP);
        assert!(chunks.len() >= 2);
        let joined = join_chunks(&chunks);
        assert!(joined.contains("日本語のテスト段落です。"));
    }

    #[test]
    fn filter_clause_rejects_dates_and_unknown_keys() {
        let mut bad_date = Map::new();
        bad_date.insert("provenance.written_at".into(), json!("2026-01-01"));
        assert!(matches!(
            filter_clause(Some(&bad_date)),
            Err(BackendError::Query(_))
        ));

        let mut bad_key = Map::new();
        bad_key.insert("content".into(), json!("hello"));
        assert!(matches!(
            filter_clause(Some(&bad_key)),
            Err(BackendError::Query(_))
        ));

        let mut good = Map::new();
        good.insert("tags".into(), json!(["a", "b"]));
        good.insert("dataset".into(), json!("notes"));
        let clauses = filter_clause(Some(&good)).unwrap();
        assert_eq!(clauses.len(), 2);
    }

    #[test]
    fn ensure_indices_tolerates_403_when_index_and_alias_exist() {
        // 4 PUTs (1st returns 403 -> HEAD 200; others 200), then POST _aliases 403 -> GET _alias 200.
        let es = QueueEs::new(vec![
            Ok(EsResponse {
                status: 403,
                body: json!({"error": {"type": "security_exception"}}),
            }),
            ok_resp(Value::Null), // HEAD /memory-fact -> 200
            ok_resp(json!({"acknowledged": true})),
            ok_resp(json!({"acknowledged": true})),
            ok_resp(json!({"acknowledged": true})),
            Ok(EsResponse {
                status: 403,
                body: json!({"error": {"type": "security_exception"}}),
            }),
            ok_resp(json!({
                "memory-fact": {},
                "memory-knowledge": {},
                "memory-episode": {}
            })),
        ]);
        let cfg = EsConfig::default();
        now(ensure_indices(&es, &cfg, 1, Duration::from_secs(0), |_| {
            std::future::ready(())
        }))
        .unwrap();
        assert_eq!(es.calls.lock().unwrap().len(), 7);
    }

    #[test]
    fn recall_degrades_to_bm25_only_when_embedder_fails() {
        let es = QueueEs::new(vec![ok_resp(json!({
            "hits": {
                "hits": [{
                    "_id": "f1",
                    "_source": {
                        "content": "rust",
                        "memory_type": "fact",
                        "tags": ["lang"],
                        "provenance": {"written_at": "2026-12-20T00:00:00Z"},
                        "use_count": 0
                    }
                }]
            }
        }))]);
        let emb = StubEmbedder::failing();
        let cfg = EsConfig::default();
        let res = now(recall(
            &es,
            &emb,
            Option::<&StubClaude>::None,
            &cfg,
            "rust",
            None,
            10,
            None,
            true,
        ))
        .unwrap();
        assert_eq!(res.degraded.as_deref(), Some("bm25-only"));
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].id, "f1");
        assert_eq!(res.hits[0].doc_id, "f1");
    }

    #[test]
    fn recall_dedups_by_doc_id_and_runs_rerank_when_enabled() {
        let es = QueueEs::new(vec![
            ok_resp(json!({
                "hits": {
                    "hits": [
                        {
                            "_id": "k1_c0",
                            "_source": {
                                "parent_id": "doc1",
                                "chunk_index": 0,
                                "content": "chunk 0",
                                "memory_type": "knowledge",
                                "tags": ["hobby"],
                                "provenance": {"written_at": "2026-12-20T00:00:00Z"}
                            }
                        },
                        {
                            "_id": "k1_c1",
                            "_source": {
                                "parent_id": "doc1",
                                "chunk_index": 1,
                                "content": "chunk 1",
                                "memory_type": "knowledge",
                                "tags": ["hobby"],
                                "provenance": {"written_at": "2026-12-20T00:00:00Z"}
                            }
                        },
                        {
                            "_id": "f2",
                            "_source": {
                                "content": "fact 2",
                                "memory_type": "fact",
                                "tags": ["hobby"],
                                "provenance": {"written_at": "2026-12-20T00:00:00Z"}
                            }
                        }
                    ]
                }
            })),
            ok_resp(json!({"hits": {"hits": []}})),
        ]);
        let emb = StubEmbedder::ok();
        let claude = StubClaude(Ok(json!({"order": [1, 0]})));
        let cfg = EsConfig {
            claude_rerank: true,
            rerank: RerankConfig {
                egress: crate::rerank::EgressConfig {
                    data_class: Some("personal".to_owned()),
                    work_data_markers: None,
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let res = now(recall(
            &es,
            &emb,
            Some(&claude),
            &cfg,
            "query",
            None,
            10,
            None,
            true,
        ))
        .unwrap();
        assert_eq!(res.degraded, None);
        assert_eq!(res.hits.len(), 2);
        // Reranked order puts f2 before doc1.
        assert_eq!(res.hits[0].id, "f2");
        assert_eq!(res.hits[1].doc_id, "doc1");
    }

    #[test]
    fn remember_fact_enriches_and_prefixes_embedding_when_enabled() {
        let es = QueueEs::new(vec![
            ok_resp(json!({"hits": {"hits": []}})), // dedup miss
            ok_resp(json!({"_id": "fact-123"})),
        ]);
        let emb = StubEmbedder::ok();
        let claude = StubClaude(Ok(json!({
            "tags": ["rust"],
            "summary": "A summary.",
            "context_header": "Context header."
        })));
        let cfg = EsConfig {
            claude_enrich: true,
            claude_enrich_embed: true,
            enrich: EnrichConfig {
                egress: crate::rerank::EgressConfig {
                    data_class: Some("personal".to_owned()),
                    work_data_markers: None,
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let out = now(remember_fact(
            &es,
            &emb,
            Some(&claude),
            &cfg,
            "Rust body",
            None,
            Map::new(),
        ))
        .unwrap();
        assert_eq!(out.action, "added");
        assert_eq!(out.id, "fact-123");

        let seen = emb.inputs_seen.lock().unwrap();
        assert_eq!(seen[0].0, vec!["Context header.\n\nRust body".to_owned()]);

        let calls = es.calls.lock().unwrap();
        assert_eq!(calls[1].path, "/memory-fact/_doc");
        assert_eq!(
            calls[1].query,
            vec![("refresh".to_owned(), "wait_for".to_owned())]
        );
        if let EsBody::Json(ref body) = calls[1].body {
            assert_eq!(body["content"], "Rust body");
            assert_eq!(body["enrichment"]["context_header"], "Context header.");
        } else {
            panic!("expected JSON body");
        }
    }

    #[test]
    fn remember_fact_dedup_unions_missing_tags() {
        let es = QueueEs::new(vec![
            ok_resp(json!({
                "hits": {
                    "hits": [{
                        "_id": "existing-1",
                        "_source": {"reconcile_status": "reconciled", "tags": ["a"]}
                    }]
                }
            })),
            ok_resp(json!({"result": "updated"})),
        ]);
        let emb = StubEmbedder::ok();
        let cfg = EsConfig::default();
        let tags = vec!["a".to_owned(), "b".to_owned(), "b".to_owned()];
        let out = now(remember_fact(
            &es,
            &emb,
            Option::<&StubClaude>::None,
            &cfg,
            "same text",
            Some(&tags),
            Map::new(),
        ))
        .unwrap();
        assert_eq!(out.action, "noop");
        assert_eq!(out.tags_added, Some(vec!["b".to_owned()]));
        let calls = es.calls.lock().unwrap();
        assert_eq!(calls[1].path, "/memory-fact/_update/existing-1");
        assert_eq!(
            calls[1].query,
            vec![
                ("refresh".to_owned(), "wait_for".to_owned()),
                ("retry_on_conflict".to_owned(), "3".to_owned())
            ]
        );
    }

    #[test]
    fn supersede_checks_policy_and_authz() {
        let es = QueueEs::new(vec![ok_resp(json!({
            "hits": {
                "hits": [{
                    "_index": "memory-fact",
                    "_id": "f1",
                    "_source": {
                        "provenance": {"agent": "user-a", "source_class": "user-stated"}
                    }
                }]
            }
        }))]);
        let cfg = EsConfig::default();
        let err = now(supersede(
            &es,
            &cfg,
            Some("f1"),
            None,
            None,
            Some(Grant::ClientCredentials),
            "memory-keeper",
            None,
        ))
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "grant=client_credentials agent=memory-keeper not permitted to forget id=f1"
        );
    }

    #[test]
    fn scalar_tags_preserved_in_prior_doc_tags_and_revise() {
        let es = QueueEs::new(vec![ok_resp(json!({
            "hits": {
                "hits": [{
                    "_id": "k1",
                    "_source": {"tags": "work"}
                }]
            }
        }))]);
        let cfg = EsConfig::default();
        let tags = now(prior_doc_tags(&es, &cfg, "notes", "k")).unwrap();
        assert_eq!(tags, vec!["work".to_owned()]);
    }

    #[test]
    fn empty_doc_key_is_content_hashed_in_plan_ingest() {
        let plan = plan_ingest("hello world", Some(""), true);
        match plan {
            IngestPlan::Inline { doc_key, .. } => {
                assert_eq!(doc_key, content_hash("hello world"));
            }
            _ => panic!("expected inline plan"),
        }
    }

    #[test]
    fn supersede_by_dataset_doc_key_refuses_if_any_chunk_denied() {
        let es = QueueEs::new(vec![ok_resp(json!({
            "hits": {
                "hits": [{
                    "_id": "c1",
                    "_source": {
                        "provenance": {"agent": "alice", "source_class": "user-stated"}
                    }
                }]
            }
        }))]);
        let cfg = EsConfig::default();
        let err = now(supersede(
            &es,
            &cfg,
            None,
            Some("notes"),
            Some("k1"),
            Some(Grant::ClientCredentials),
            "alice",
            None,
        ))
        .unwrap_err();
        assert_eq!(err, BackendError::PolicyDenied);
        assert_eq!(es.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn revise_knowledge_preserves_empty_and_non_string_dataset_for_egress() {
        let cfg = EsConfig {
            claude_enrich: true,
            enrich: EnrichConfig {
                egress: crate::rerank::EgressConfig {
                    data_class: Some("personal".to_owned()),
                    work_data_markers: None,
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let emb = StubEmbedder::ok();
        let claude = StubClaude(Ok(json!({
            "tags": ["t"],
            "summary": "s",
            "context_header": "h"
        })));

        // A: non-string dataset ["work"] must not become "notes" and must block enrichment.
        let es_arr = QueueEs::new(vec![
            ok_resp(json!({
                "hits": {
                    "hits": [{
                        "_index": "memory-knowledge",
                        "_id": "old",
                        "_source": {
                            "memory_type": "knowledge",
                            "dataset": ["work"],
                            "doc_key": "k1",
                            "parent_id": "p1",
                            "tags": ["t"],
                            "provenance": {"agent": "me", "source_class": "user-stated"}
                        }
                    }]
                }
            })),
            ok_resp(json!({"items": [], "errors": false})),
            ok_resp(json!({"updated": 1})),
            ok_resp(json!({"updated": 1})),
        ]);
        now(revise(
            &es_arr,
            &emb,
            Some(&claude),
            &cfg,
            "old",
            "new text",
            Map::new(),
            Some(Grant::AuthorizationCode),
            "me",
        ))
        .unwrap();
        let calls_arr = es_arr.calls.lock().unwrap();
        if let EsBody::NdJson(ref nd) = calls_arr[1].body {
            assert!(!nd.contains("enrichment"));
            assert!(nd.contains(r#""dataset":["work"]"#));
        } else {
            panic!("expected ndjson bulk body");
        }

        // B: empty dataset "" must be kept as "", not replaced with "notes".
        let es_empty = QueueEs::new(vec![
            ok_resp(json!({
                "hits": {
                    "hits": [{
                        "_index": "memory-knowledge",
                        "_id": "old",
                        "_source": {
                            "memory_type": "knowledge",
                            "dataset": "",
                            "doc_key": "k1",
                            "parent_id": "p1",
                            "tags": ["t"],
                            "provenance": {"agent": "me", "source_class": "user-stated"}
                        }
                    }]
                }
            })),
            ok_resp(json!({"items": [], "errors": false})),
            ok_resp(json!({"updated": 1})),
            ok_resp(json!({"updated": 1})),
        ]);
        now(revise(
            &es_empty,
            &emb,
            Option::<&StubClaude>::None,
            &cfg,
            "old",
            "new text",
            Map::new(),
            Some(Grant::AuthorizationCode),
            "me",
        ))
        .unwrap();
        let calls_empty = es_empty.calls.lock().unwrap();
        if let EsBody::NdJson(ref nd) = calls_empty[1].body {
            assert!(nd.contains(r#""dataset":"""#));
        } else {
            panic!("expected ndjson bulk body");
        }
    }

    #[test]
    fn supersede_by_dataset_doc_key_uses_size1_user_stated_guard_and_must_not() {
        let cfg = EsConfig::default();

        // Missing grant is refused immediately.
        let es_none = QueueEs::new(vec![]);
        let err_none = now(supersede(
            &es_none,
            &cfg,
            None,
            Some("notes"),
            Some("k1"),
            None,
            "alice",
            None,
        ))
        .unwrap_err();
        assert_eq!(err_none, BackendError::PolicyDenied);

        // ClientCredentials with no user-stated chunks sends size=1 check, then _update_by_query with must_not user-stated.
        let es_cc = QueueEs::new(vec![
            ok_resp(json!({"hits": {"hits": []}})),
            ok_resp(json!({"updated": 2})),
        ]);
        let count = now(supersede(
            &es_cc,
            &cfg,
            None,
            Some("notes"),
            Some("k1"),
            Some(Grant::ClientCredentials),
            "alice",
            None,
        ))
        .unwrap();
        assert_eq!(count, 2);
        let calls = es_cc.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        if let EsBody::Json(ref search_body) = calls[0].body {
            assert_eq!(search_body["size"], 1);
            let s = search_body.to_string();
            assert!(s.contains("user-stated"));
        } else {
            panic!("expected json search body");
        }
        if let EsBody::Json(ref upd_body) = calls[1].body {
            let s = upd_body["query"]["bool"]["must_not"].to_string();
            assert!(s.contains("user-stated"));
        } else {
            panic!("expected json update body");
        }
    }

    #[test]
    fn enrich_egress_blocks_dataset_doc_key_revise_and_inherited_work_tags() {
        let mut cfg = EsConfig {
            claude_enrich: true,
            enrich: EnrichConfig {
                egress: crate::rerank::EgressConfig {
                    data_class: Some("personal".to_owned()),
                    work_data_markers: None,
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let emb = StubEmbedder::ok();
        let claude = StubClaude(Ok(json!({
            "tags": ["t"],
            "summary": "s",
            "context_header": "h"
        })));

        // dataset="work-notes" -> no enrichment
        let es_ds = QueueEs::new(vec![
            ok_resp(json!({"items": [], "errors": false})),
            ok_resp(json!({"updated": 0})),
        ]);
        now(ingest_chunks(
            &es_ds,
            &emb,
            Some(&claude),
            &cfg,
            &["doc".into()],
            "work-notes",
            "k",
            "doc1",
            Map::new(),
            None,
            Some(&[]),
        ))
        .unwrap();
        let body = format!("{:?}", es_ds.calls.lock().unwrap()[0].body);
        assert!(!body.contains("enrichment"));

        // doc_key="h/-home-work-repo/n" -> no enrichment
        let es_dk = QueueEs::new(vec![
            ok_resp(json!({"items": [], "errors": false})),
            ok_resp(json!({"updated": 0})),
        ]);
        now(ingest_chunks(
            &es_dk,
            &emb,
            Some(&claude),
            &cfg,
            &["doc".into()],
            "file-memory",
            "h/-home-work-repo/n",
            "doc2",
            Map::new(),
            None,
            Some(&[]),
        ))
        .unwrap();
        let body_dk = format!("{:?}", es_dk.calls.lock().unwrap()[0].body);
        assert!(!body_dk.contains("enrichment"));

        // inherited scalar work tag -> preserved & no enrichment
        let es_inh = QueueEs::new(vec![
            ok_resp(json!({"hits": {"hits": [{"_id": "p", "_source": {"tags": "work"}}]}})),
            ok_resp(json!({"items": [], "errors": false})),
            ok_resp(json!({"updated": 0})),
        ]);
        now(ingest_chunks(
            &es_inh,
            &emb,
            Some(&claude),
            &cfg,
            &["doc".into()],
            "notes",
            "k",
            "doc3",
            Map::new(),
            None,
            None,
        ))
        .unwrap();
        let body_inh = format!("{:?}", es_inh.calls.lock().unwrap()[1].body);
        assert!(!body_inh.contains("enrichment"));
        assert!(body_inh.contains("work"));

        // revise fact with work tag -> no enrichment
        cfg.claude_enrich = true;
        let es_rev = QueueEs::new(vec![
            ok_resp(json!({
                "hits": {
                    "hits": [{
                        "_index": "memory-fact",
                        "_id": "old",
                        "_source": {
                            "memory_type": "fact",
                            "tags": ["work"],
                            "provenance": {"agent": "me", "source_class": "user-stated"}
                        }
                    }]
                }
            })),
            ok_resp(json!({"_id": "new"})),
            ok_resp(json!({"result": "updated"})),
        ]);
        now(revise(
            &es_rev,
            &emb,
            Some(&claude),
            &cfg,
            "old",
            "new text",
            Map::new(),
            Some(Grant::AuthorizationCode),
            "me",
        ))
        .unwrap();
        if let EsBody::Json(ref doc) = es_rev.calls.lock().unwrap()[1].body {
            assert!(doc.get("enrichment").is_none());
        } else {
            panic!("expected JSON body");
        }
    }
}
