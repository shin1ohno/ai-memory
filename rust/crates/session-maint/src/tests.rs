//! Unit tests for `ai-memory-session-maint` using in-memory fakes only.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use memory_core::{EsBackend, EsBody, EsError, EsRequest, EsResponse, Method};
use serde_json::{Value, json};
use sessions::seam::{
    Aborted, ArchiveCodec, ArchiveError, ArchiveNames, BadLine, Env, HmacKey, HttpError,
    JournalError, Json, KindCounts, Maintenance, MessageScope, ObjectKind, ObjectStore, OverBudget,
    PendingEmbed, RedactError, Redactor, RunSummary, ScanOutcome, SegmentCodec, SessionStore,
    StoreError, VersionedDoc, WriteJournal, WriteOp,
};

use crate::config::MaintConfig;
use crate::lock::LockGuard;
use crate::maint::SessionMaint;
use crate::util::{DAY_SECS, format_iso, sha256_hex};
use crate::{parse_args, summary_json};

// ---------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct DocEntry {
    source: Json,
    seq_no: i64,
    primary_term: i64,
}

#[derive(Default)]
struct EsState {
    indices: BTreeMap<String, BTreeMap<String, DocEntry>>,
    stats_docs: Vec<Json>,
    fail_stats: bool,
    fail_search_index: Option<String>,
    fail_bulk: bool,
    bulk_conflict_ids: BTreeSet<String>,
    next_seq: i64,
}

#[derive(Clone, Default)]
struct FakeEs {
    state: Arc<Mutex<EsState>>,
}

impl FakeEs {
    fn insert(&self, index: &str, id: &str, source: Json) {
        let mut st = self.state.lock().unwrap();
        st.next_seq += 1;
        let seq = st.next_seq;
        st.indices.entry(index.to_owned()).or_default().insert(
            id.to_owned(),
            DocEntry {
                source,
                seq_no: seq,
                primary_term: 1,
            },
        );
    }

    fn get(&self, index: &str, id: &str) -> Option<DocEntry> {
        let st = self.state.lock().unwrap();
        st.indices.get(index)?.get(id).cloned()
    }
}

impl EsBackend for FakeEs {
    async fn call(&self, req: EsRequest) -> Result<EsResponse, EsError> {
        let mut st = self.state.lock().unwrap();
        let path = req.path.as_str();

        // POST /{index}/_search
        if req.method == Method::Post && path.ends_with("/_search") {
            let index = path.trim_start_matches('/').trim_end_matches("/_search");
            if st.fail_search_index.as_deref() == Some(index) {
                return Ok(EsResponse {
                    status: 503,
                    body: json!({}),
                });
            }
            let Some(docs) = st.indices.get(index) else {
                return Ok(EsResponse {
                    status: 404,
                    body: json!({}),
                });
            };
            let body = match &req.body {
                EsBody::Json(v) => v.clone(),
                _ => json!({}),
            };
            let size = body.get("size").and_then(Value::as_u64).unwrap_or(200) as usize;
            let query = body.get("query").unwrap_or(&Value::Null);
            let mut hits = Vec::new();
            for (id, entry) in docs {
                if matches_query(id, &entry.source, query) {
                    hits.push(json!({
                        "_id": id,
                        "_seq_no": entry.seq_no,
                        "_primary_term": entry.primary_term,
                        "_source": entry.source,
                    }));
                    if hits.len() >= size {
                        break;
                    }
                }
            }
            return Ok(EsResponse {
                status: 200,
                body: json!({ "hits": { "hits": hits } }),
            });
        }

        // DELETE /{index}/_doc/{id}
        if req.method == Method::Delete && path.contains("/_doc/") {
            let trimmed = path.trim_start_matches('/');
            let Some((index, doc_id)) = trimmed.split_once("/_doc/") else {
                return Ok(EsResponse {
                    status: 400,
                    body: json!({}),
                });
            };
            let req_seq: Option<i64> = req
                .query
                .iter()
                .find(|(k, _)| k == "if_seq_no")
                .and_then(|(_, v)| v.parse().ok());
            let req_term: Option<i64> = req
                .query
                .iter()
                .find(|(k, _)| k == "if_primary_term")
                .and_then(|(_, v)| v.parse().ok());
            let Some(docs) = st.indices.get_mut(index) else {
                return Ok(EsResponse {
                    status: 404,
                    body: json!({}),
                });
            };
            let Some(existing) = docs.get(doc_id) else {
                return Ok(EsResponse {
                    status: 404,
                    body: json!({}),
                });
            };
            if let (Some(s), Some(t)) = (req_seq, req_term)
                && (existing.seq_no != s || existing.primary_term != t)
            {
                return Ok(EsResponse {
                    status: 409,
                    body: json!({}),
                });
            }
            docs.remove(doc_id);
            return Ok(EsResponse {
                status: 200,
                body: json!({ "result": "deleted" }),
            });
        }

        // POST /_bulk
        if req.method == Method::Post && path == "/_bulk" {
            if st.fail_bulk {
                return Ok(EsResponse {
                    status: 503,
                    body: json!({}),
                });
            }
            let EsBody::NdJson(ndjson) = &req.body else {
                return Ok(EsResponse {
                    status: 400,
                    body: json!({}),
                });
            };
            let lines: Vec<&str> = ndjson.lines().collect();
            let mut items = Vec::new();
            for pair in lines.as_chunks::<2>().0 {
                let meta: Json = serde_json::from_str(pair[0]).unwrap();
                let doc_wrap: Json = serde_json::from_str(pair[1]).unwrap();
                let upd = meta.get("update").unwrap();
                let index = upd.get("_index").and_then(Value::as_str).unwrap();
                let id = upd.get("_id").and_then(Value::as_str).unwrap();
                let req_seq = upd.get("if_seq_no").and_then(Value::as_i64);
                let req_term = upd.get("if_primary_term").and_then(Value::as_i64);

                if st.bulk_conflict_ids.contains(id) {
                    items.push(json!({ "update": { "status": 409, "error": { "type": "version_conflict_engine_exception" } } }));
                    continue;
                }
                st.next_seq += 1;
                let new_seq = st.next_seq;
                let docs = st.indices.entry(index.to_owned()).or_default();
                if let Some(entry) = docs.get_mut(id) {
                    if let (Some(s), Some(t)) = (req_seq, req_term)
                        && (entry.seq_no != s || entry.primary_term != t)
                    {
                        items.push(json!({ "update": { "status": 409, "error": { "type": "version_conflict_engine_exception" } } }));
                        continue;
                    }
                    if let Some(patch) = doc_wrap.get("doc").and_then(Value::as_object)
                        && let Some(obj) = entry.source.as_object_mut()
                    {
                        for (k, v) in patch {
                            obj.insert(k.clone(), v.clone());
                        }
                    }
                    entry.seq_no = new_seq;
                    items.push(json!({ "update": { "status": 200 } }));
                } else {
                    items.push(json!({ "update": { "status": 404, "error": { "type": "document_missing_exception" } } }));
                }
            }
            return Ok(EsResponse {
                status: 200,
                body: json!({ "items": items }),
            });
        }

        // POST /{stats_index}/_doc
        if req.method == Method::Post && path.ends_with("/_doc") {
            if st.fail_stats {
                return Ok(EsResponse {
                    status: 503,
                    body: json!({}),
                });
            }
            if let EsBody::Json(v) = &req.body {
                st.stats_docs.push(v.clone());
            }
            return Ok(EsResponse {
                status: 201,
                body: json!({ "result": "created" }),
            });
        }

        Ok(EsResponse {
            status: 404,
            body: json!({}),
        })
    }
}

fn matches_query(id: &str, src: &Json, query: &Json) -> bool {
    if let Some(b) = query.get("bool") {
        if let Some(filters) = b.get("filter").and_then(Value::as_array)
            && !filters.iter().all(|f| matches_query(id, src, f))
        {
            return false;
        }
        if let Some(must_not) = b.get("must_not").and_then(Value::as_array)
            && must_not.iter().any(|m| matches_query(id, src, m))
        {
            return false;
        }
        return true;
    }
    if let Some(ids) = query
        .get("ids")
        .and_then(|v| v.get("values"))
        .and_then(Value::as_array)
    {
        return ids.iter().any(|v| v.as_str() == Some(id));
    }
    if let Some(field) = query
        .get("exists")
        .and_then(|v| v.get("field"))
        .and_then(Value::as_str)
    {
        return src.get(field).is_some_and(|v| !v.is_null());
    }
    if let Some(term_obj) = query.get("term").and_then(Value::as_object) {
        return term_obj.iter().all(|(k, v)| src.get(k) == Some(v));
    }
    if let Some(range_obj) = query.get("range").and_then(Value::as_object) {
        return range_obj.iter().all(|(k, cond)| {
            let Some(val) = src.get(k).and_then(Value::as_str) else {
                return false;
            };
            if let Some(lt) = cond.get("lt").and_then(Value::as_str) {
                return val < lt;
            }
            true
        });
    }
    true
}

#[derive(Default)]
struct ArchiveState {
    objects: BTreeMap<String, Vec<u8>>,
    fail_put_on_name: Option<String>,
    fail_put_remaining: usize,
    fail_list: bool,
    fail_get: bool,
}

#[derive(Clone, Default)]
struct FakeObjectStore {
    state: Arc<Mutex<ArchiveState>>,
}

impl FakeObjectStore {
    fn put_raw(&self, name: &str, data: Vec<u8>) {
        self.state
            .lock()
            .unwrap()
            .objects
            .insert(name.to_owned(), data);
    }

    fn get_raw(&self, name: &str) -> Option<Vec<u8>> {
        self.state.lock().unwrap().objects.get(name).cloned()
    }
}

impl ObjectStore for FakeObjectStore {
    async fn put(&self, name: &str, data: &[u8]) -> Result<(), ArchiveError> {
        let mut st = self.state.lock().unwrap();
        if st.fail_put_on_name.as_deref() == Some(name) && st.fail_put_remaining > 0 {
            st.fail_put_remaining -= 1;
            return Err(ArchiveError::Unavailable("injected put failure".to_owned()));
        }
        st.objects.insert(name.to_owned(), data.to_vec());
        Ok(())
    }

    async fn get(&self, name: &str) -> Result<Vec<u8>, ArchiveError> {
        let st = self.state.lock().unwrap();
        if st.fail_get {
            return Err(ArchiveError::Unavailable("injected get failure".to_owned()));
        }
        st.objects.get(name).cloned().ok_or(ArchiveError::NotFound)
    }

    async fn delete(&self, name: &str) -> Result<(), ArchiveError> {
        self.state.lock().unwrap().objects.remove(name);
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, ArchiveError> {
        let st = self.state.lock().unwrap();
        if st.fail_list {
            return Err(ArchiveError::Unavailable(
                "injected list failure".to_owned(),
            ));
        }
        Ok(st
            .objects
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }
}

#[derive(Default)]
struct StoreControl {
    archive_mode: ArchiveMode,
    conflict_on_put: BTreeSet<String>,
    fail_on_put: BTreeSet<String>,
    forgotten_purged: Vec<String>,
    embedded_batches: Vec<Vec<PendingEmbed>>,
}

#[derive(Default, Clone, Copy)]
enum ArchiveMode {
    #[default]
    Enabled,
    Disabled,
    Misconfigured,
}

#[derive(Clone)]
struct FakeSessionStore {
    es: FakeEs,
    session_index: String,
    message_index: String,
    archive: FakeObjectStore,
    ctrl: Arc<Mutex<StoreControl>>,
}

impl FakeSessionStore {
    fn new(es: FakeEs, archive: FakeObjectStore) -> Self {
        Self {
            es,
            session_index: "memory-session".to_owned(),
            message_index: "memory-session-message".to_owned(),
            archive,
            ctrl: Arc::new(Mutex::new(StoreControl::default())),
        }
    }
}

impl SessionStore for FakeSessionStore {
    type Archive = FakeObjectStore;

    async fn get_session(&self, session_key: &str) -> Result<Option<VersionedDoc>, StoreError> {
        Ok(self
            .es
            .get(&self.session_index, session_key)
            .map(|e| VersionedDoc {
                source: e.source,
                seq_no: e.seq_no,
                primary_term: e.primary_term,
            }))
    }

    async fn put_session(
        &self,
        session_key: &str,
        doc: &Json,
        cond: Option<(i64, i64)>,
    ) -> Result<(), StoreError> {
        let ctrl = self.ctrl.lock().unwrap();
        if ctrl.fail_on_put.contains(session_key) {
            return Err(StoreError::Unavailable(
                "injected put_session error".to_owned(),
            ));
        }
        if ctrl.conflict_on_put.contains(session_key) {
            return Err(StoreError::Conflict);
        }
        drop(ctrl);

        let mut st = self.es.state.lock().unwrap();
        st.next_seq += 1;
        let new_seq = st.next_seq;
        let docs = st.indices.entry(self.session_index.clone()).or_default();
        match (docs.get_mut(session_key), cond) {
            (Some(existing), Some((seq, term))) => {
                if existing.seq_no != seq || existing.primary_term != term {
                    return Err(StoreError::Conflict);
                }
                existing.source = doc.clone();
                existing.seq_no = new_seq;
                Ok(())
            }
            (None, None) => {
                docs.insert(
                    session_key.to_owned(),
                    DocEntry {
                        source: doc.clone(),
                        seq_no: new_seq,
                        primary_term: 1,
                    },
                );
                Ok(())
            }
            _ => Err(StoreError::Conflict),
        }
    }

    async fn delete_messages(
        &self,
        session_key: &str,
        _scope: &MessageScope,
    ) -> Result<u64, StoreError> {
        let mut st = self.es.state.lock().unwrap();
        let Some(docs) = st.indices.get_mut(&self.message_index) else {
            return Ok(0);
        };
        let keys: Vec<String> = docs
            .iter()
            .filter(|(_, e)| {
                e.source.get("session_key").and_then(Value::as_str) == Some(session_key)
            })
            .map(|(k, _)| k.clone())
            .collect();
        let n = keys.len() as u64;
        for k in keys {
            docs.remove(&k);
        }
        Ok(n)
    }

    async fn embed_docs(&self, docs: &[PendingEmbed]) {
        self.ctrl
            .lock()
            .unwrap()
            .embedded_batches
            .push(docs.to_vec());
        let mut st = self.es.state.lock().unwrap();
        if let Some(msg_docs) = st.indices.get_mut(&self.message_index) {
            for d in docs {
                if let Some(entry) = msg_docs.get_mut(&d.id)
                    && let Some(obj) = entry.source.as_object_mut()
                {
                    obj.insert("embedding_status".to_owned(), json!("ok"));
                }
            }
        }
    }

    fn is_purged_doc(&self, src: &Json) -> bool {
        src.get("purged_at").is_some_and(|v| !v.is_null())
    }

    fn purged_form(&self, src: &Json, purged_by: &str) -> Json {
        json!({
            "session_key": src.get("session_key").cloned().unwrap_or(Value::Null),
            "host": src.get("host").cloned().unwrap_or(Value::Null),
            "purged_at": "2026-12-20T00:00:00Z",
            "purged_by": purged_by,
        })
    }

    fn forget_purged(&self, session_key: &str) {
        self.ctrl
            .lock()
            .unwrap()
            .forgotten_purged
            .push(session_key.to_owned());
    }

    fn archive(&self) -> Result<Option<&Self::Archive>, HttpError> {
        match self.ctrl.lock().unwrap().archive_mode {
            ArchiveMode::Enabled => Ok(Some(&self.archive)),
            ArchiveMode::Disabled => Ok(None),
            ArchiveMode::Misconfigured => Err(HttpError::new(503, "archive_unavailable")),
        }
    }
}

struct FakeRedactor {
    version: &'static str,
    valid_key_path: Option<String>,
}

impl Default for FakeRedactor {
    fn default() -> Self {
        Self {
            version: "r2",
            valid_key_path: Some("/tmp/fake-redact.key".to_owned()),
        }
    }
}

impl Redactor for FakeRedactor {
    fn ruleset_version(&self) -> &'static str {
        self.version
    }

    fn supports(&self, version: &str) -> bool {
        version == self.version || version == "r1"
    }

    fn load_key(&self, path: &str) -> Result<HmacKey, RedactError> {
        if self.valid_key_path.as_deref() == Some(path) && !path.is_empty() {
            Ok(HmacKey(b"secret-hmac-key".to_vec()))
        } else {
            Err(RedactError::KeyMissing("missing key".to_owned()))
        }
    }

    fn redact_text(
        &self,
        text: &str,
        _key: &HmacKey,
        _version: &str,
    ) -> Result<(String, KindCounts), RedactError> {
        let mut counts = KindCounts::new();
        let out = if text.contains("SECRET") {
            counts.insert("secret".to_owned(), 1);
            text.replace("SECRET", "[REDACTED:secret]")
        } else {
            text.to_owned()
        };
        Ok((out, counts))
    }

    fn redact_record(
        &self,
        record: &Json,
        key: &HmacKey,
        version: &str,
    ) -> Result<(Json, KindCounts), RedactError> {
        let mut total = KindCounts::new();
        let val = redact_json_value(record, self, key, version, &mut total)?;
        Ok((val, total))
    }

    fn detect_record(
        &self,
        _record: &Json,
        _version: &str,
        _check: Option<&mut dyn FnMut() -> Result<(), Aborted>>,
    ) -> Result<Vec<String>, RedactError> {
        Ok(Vec::new())
    }

    fn detect_text(
        &self,
        _text: &str,
        _version: &str,
        _max_chars: usize,
    ) -> Result<Vec<String>, RedactError> {
        Ok(Vec::new())
    }
}

fn redact_json_value(
    v: &Json,
    r: &FakeRedactor,
    key: &HmacKey,
    version: &str,
    counts: &mut KindCounts,
) -> Result<Json, RedactError> {
    match v {
        Value::String(s) => {
            let (masked, c) = r.redact_text(s, key, version)?;
            for (k, n) in c {
                *counts.entry(k).or_insert(0) += n;
            }
            Ok(Value::String(masked))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(redact_json_value(item, r, key, version, counts)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(obj) => {
            let mut out = serde_json::Map::new();
            for (k, val) in obj {
                out.insert(k.clone(), redact_json_value(val, r, key, version, counts)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

#[derive(Default)]
struct FakeArchiveNames;

impl ArchiveNames for FakeArchiveNames {
    fn object_name(
        &self,
        host: &str,
        session_key: &str,
        kind: &ObjectKind,
    ) -> Result<String, ArchiveError> {
        if !self.is_valid_host(host) || !self.is_valid_session_key(session_key) {
            return Err(ArchiveError::InvalidName("bad name".to_owned()));
        }
        Ok(match kind {
            ObjectKind::Prefix => format!("sessions/{host}/{session_key}/"),
            ObjectKind::Segment { generation, offset } => {
                format!("sessions/{host}/{session_key}/g{generation}/{offset:012}.jsonl.zst")
            }
            ObjectKind::ToolResult { name } => {
                format!("sessions/{host}/{session_key}/tool-results/{name}.zst")
            }
        })
    }

    fn is_valid_host(&self, host: &str) -> bool {
        !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }

    fn is_valid_session_id(&self, session_id: &str) -> bool {
        !session_id.is_empty()
    }

    fn is_valid_tool_result_name(&self, name: &str) -> bool {
        !name.is_empty()
    }

    fn is_valid_session_key(&self, session_key: &str) -> bool {
        !session_key.is_empty()
    }
}

#[derive(Default)]
struct FakeArchiveCodec;

impl ArchiveCodec for FakeArchiveCodec {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, ArchiveError> {
        let mut out = b"ZST:".to_vec();
        out.extend_from_slice(data);
        Ok(out)
    }

    fn decompress(&self, data: &[u8], max_output: usize) -> Result<Vec<u8>, ArchiveError> {
        let Some(body) = data.strip_prefix(b"ZST:") else {
            return Err(ArchiveError::Corrupt("bad zst header".to_owned()));
        };
        if body.len() > max_output {
            return Err(ArchiveError::Corrupt("exceeded max_output".to_owned()));
        }
        Ok(body.to_vec())
    }
}

#[derive(Default)]
struct FakeSegmentCodec;

impl SegmentCodec for FakeSegmentCodec {
    fn strict_load(&self, line: &str) -> Result<(Json, usize), BadLine> {
        let v: Json = serde_json::from_str(line).map_err(|_| BadLine("invalid-json".to_owned()))?;
        Ok((v, 1))
    }

    fn canonical_line(&self, rec: &Json) -> Result<String, BadLine> {
        serde_json::to_string(rec).map_err(|_| BadLine("invalid-json".to_owned()))
    }

    fn scan_segment<R: Redactor>(
        &self,
        _redactor: &R,
        _lines: &[String],
        _version: &str,
        _deadline: Option<Instant>,
    ) -> Result<ScanOutcome, OverBudget> {
        unreachable!("not used by maintenance")
    }
}

#[derive(Clone, Default)]
struct FakeJournal {
    entries: Arc<Mutex<Vec<(WriteOp, String)>>>,
    fail_on_op: Arc<Mutex<Option<WriteOp>>>,
}

impl WriteJournal for FakeJournal {
    fn record(&self, op: WriteOp, session_key: &str) -> Result<(), JournalError> {
        if *self.fail_on_op.lock().unwrap() == Some(op) {
            return Err(JournalError("injected journal failure".to_owned()));
        }
        self.entries
            .lock()
            .unwrap()
            .push((op, session_key.to_owned()));
        Ok(())
    }
}

type TestMaint = SessionMaint<
    FakeEs,
    FakeSessionStore,
    FakeRedactor,
    FakeArchiveNames,
    FakeArchiveCodec,
    FakeSegmentCodec,
    FakeJournal,
>;

type TestHarness = (
    TestMaint,
    FakeEs,
    FakeSessionStore,
    FakeObjectStore,
    FakeJournal,
);

fn build_maint(env: Env) -> TestHarness {
    let es = FakeEs::default();
    let archive = FakeObjectStore::default();
    let store = FakeSessionStore::new(es.clone(), archive.clone());
    let journal = FakeJournal::default();
    let maint = SessionMaint {
        config: MaintConfig::from_env(&env),
        es: es.clone(),
        store: store.clone(),
        redactor: FakeRedactor::default(),
        names: FakeArchiveNames,
        codec: FakeArchiveCodec,
        segment_codec: FakeSegmentCodec,
        journal: journal.clone(),
    };
    (maint, es, store, archive, journal)
}

fn temp_lock_path(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("ai-memory-maint-test-{tag}-{nanos}.lock"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn cli_args_only_accept_run() {
    assert_eq!(parse_args(&["bin".into(), "run".into()]), Ok(()));
    assert_eq!(parse_args(&["bin".into()]), Err(64));
    assert_eq!(parse_args(&["bin".into(), "other".into()]), Err(64));
    assert_eq!(
        parse_args(&["bin".into(), "run".into(), "extra".into()]),
        Err(64)
    );
}

#[tokio::test]
async fn flock_held_returns_locked_without_touching_es() {
    let lock_path = temp_lock_path("held");
    let _held = LockGuard::try_acquire(&lock_path).unwrap();

    let (maint, es, _, _, _) = build_maint(Env::new());
    let summary = maint
        .run(1_700_000_000.0, lock_path.to_str().unwrap())
        .await;
    assert_eq!(summary, RunSummary::Locked);
    assert_eq!(summary.exit_code(), 0);
    assert_eq!(summary_json(&summary), json!({"status": "locked"}));
    assert!(es.state.lock().unwrap().stats_docs.is_empty());
}

#[tokio::test]
async fn retention_boundary_and_archive_cleanup() {
    let now = 1_760_000_000.0;
    let cutoff = now - (365 * DAY_SECS) as f64;
    let mut env = Env::new();
    env.insert(
        "SESSION_REDACT_KEY_FILE".into(),
        "/tmp/fake-redact.key".into(),
    );
    let (maint, es, _store, archive, journal) = build_maint(env);

    // 30s older than cutoff -> expired
    es.insert(
        "memory-session",
        "old-sess",
        json!({
            "session_key": "old-sess",
            "host": "pro-dev",
            "updated_at": format_iso(cutoff - 30.0),
            "redact_version": "r2",
        }),
    );
    es.insert(
        "memory-session-message",
        "m1",
        json!({ "session_key": "old-sess", "text": "hi", "redact_version": "r2" }),
    );
    archive.put_raw(
        "sessions/pro-dev/old-sess/g0/000000000000.jsonl.zst",
        b"ZST:x".to_vec(),
    );

    // 30s newer than cutoff -> kept
    es.insert(
        "memory-session",
        "fresh-sess",
        json!({
            "session_key": "fresh-sess",
            "host": "pro-dev",
            "updated_at": format_iso(cutoff + 30.0),
            "redact_version": "r2",
        }),
    );

    let counts = maint.run_once(now).await;
    assert_eq!(counts.errors, 0);
    assert_eq!(counts.expired_sessions, 1);
    assert_eq!(counts.expired_messages, 1);
    assert_eq!(counts.expired_objects, 1);
    assert!(es.get("memory-session", "old-sess").is_none());
    assert!(es.get("memory-session", "fresh-sess").is_some());
    assert!(
        archive
            .get_raw("sessions/pro-dev/old-sess/g0/000000000000.jsonl.zst")
            .is_none()
    );
    assert!(
        journal
            .entries
            .lock()
            .unwrap()
            .contains(&(WriteOp::Expire, "old-sess".to_owned()))
    );
    let stats = &es.state.lock().unwrap().stats_docs;
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0]["run_kind"], "session-maint");
    assert_eq!(stats[0]["expired_deleted"], 1);
}

#[tokio::test]
async fn retention_keeps_marker_when_archive_misconfigured_and_skips_on_conflict() {
    let now = 1_760_000_000.0;
    let cutoff = now - (365 * DAY_SECS) as f64;
    let (maint, es, store, _, _) = build_maint(Env::new());
    store.ctrl.lock().unwrap().archive_mode = ArchiveMode::Misconfigured;
    store
        .ctrl
        .lock()
        .unwrap()
        .conflict_on_put
        .insert("race-sess".to_owned());

    es.insert(
        "memory-session",
        "keep-marker",
        json!({
            "session_key": "keep-marker",
            "host": "pro-dev",
            "updated_at": format_iso(cutoff - 60.0),
            "redact_version": "r2",
        }),
    );
    es.insert(
        "memory-session",
        "race-sess",
        json!({
            "session_key": "race-sess",
            "host": "pro-dev",
            "updated_at": format_iso(cutoff - 60.0),
            "redact_version": "r2",
        }),
    );

    let counts = maint.run_once(now).await;
    // 1 error from ArchiveMode::Misconfigured; conflict is NOT an error.
    assert_eq!(counts.errors, 1);
    assert_eq!(counts.expired_sessions, 1);
    let marker = es.get("memory-session", "keep-marker").unwrap();
    assert_eq!(marker.source["purged_by"], "retention");
    let race = es.get("memory-session", "race-sess").unwrap();
    assert!(race.source.get("purged_at").is_none());
}

#[tokio::test]
async fn marker_sweep_deletes_stragglers_and_removes_old_markers_only() {
    let now = 1_760_000_000.0;
    let marker_cutoff = now - (30 * DAY_SECS) as f64;
    let (maint, es, store, archive, journal) = build_maint(Env::new());

    es.insert(
        "memory-session",
        "old-marker",
        json!({
            "session_key": "old-marker",
            "host": "pro-dev",
            "purged_at": format_iso(marker_cutoff - 30.0),
        }),
    );
    es.insert(
        "memory-session",
        "young-marker",
        json!({
            "session_key": "young-marker",
            "host": "pro-dev",
            "purged_at": format_iso(marker_cutoff + 30.0),
        }),
    );
    es.insert(
        "memory-session-message",
        "m-old",
        json!({ "session_key": "old-marker", "text": "straggler" }),
    );
    archive.put_raw(
        "sessions/pro-dev/young-marker/g0/000000000000.jsonl.zst",
        b"ZST:x".to_vec(),
    );

    let counts = maint.run_once(now).await;
    assert_eq!(counts.errors, 0);
    assert_eq!(counts.markers_swept, 2);
    assert_eq!(counts.markers_removed, 1);
    assert_eq!(counts.straggler_messages, 1);
    assert_eq!(counts.straggler_objects, 1);
    assert!(es.get("memory-session", "old-marker").is_none());
    assert!(es.get("memory-session", "young-marker").is_some());
    assert_eq!(
        store.ctrl.lock().unwrap().forgotten_purged,
        vec!["old-marker"]
    );
    assert!(
        journal
            .entries
            .lock()
            .unwrap()
            .contains(&(WriteOp::Sweep, "old-marker".to_owned()))
    );
}

#[tokio::test]
async fn pending_embeddings_batches_and_respects_batch_cap() {
    let mut env = Env::new();
    env.insert("SESSION_MAINT_EMBED_BATCHES".into(), "1".into());
    let (maint, es, store, _, journal) = build_maint(env);

    for i in 0..130 {
        es.insert(
            "memory-session-message",
            &format!("msg-{i:03}"),
            json!({
                "session_key": "s1",
                "text": format!("hello {i}"),
                "embedding_status": "pending",
            }),
        );
    }

    let counts = maint.run_once(1_760_000_000.0).await;
    assert_eq!(counts.errors, 0);
    assert_eq!(counts.embed_attempted, 128);
    assert_eq!(store.ctrl.lock().unwrap().embedded_batches.len(), 1);
    assert_eq!(store.ctrl.lock().unwrap().embedded_batches[0].len(), 128);
    assert_eq!(
        journal
            .entries
            .lock()
            .unwrap()
            .iter()
            .filter(|(op, _)| *op == WriteOp::Embed)
            .count(),
        1
    );
}

#[tokio::test]
async fn journal_failure_prevents_forward_write() {
    let now = 1_760_000_000.0;
    let cutoff = now - (365 * DAY_SECS) as f64;
    let (maint, es, _, _, journal) = build_maint(Env::new());
    *journal.fail_on_op.lock().unwrap() = Some(WriteOp::Expire);

    es.insert(
        "memory-session",
        "s-jfail",
        json!({
            "session_key": "s-jfail",
            "host": "pro-dev",
            "updated_at": format_iso(cutoff - 60.0),
            "redact_version": "r2",
        }),
    );

    let counts = maint.run_once(now).await;
    assert_eq!(counts.errors, 1);
    assert_eq!(counts.expired_sessions, 0);
    assert!(
        es.get("memory-session", "s-jfail")
            .unwrap()
            .source
            .get("purged_at")
            .is_none()
    );
}

#[tokio::test]
async fn remask_happy_path_updates_messages_archive_and_session() {
    let mut env = Env::new();
    env.insert(
        "SESSION_REDACT_KEY_FILE".into(),
        "/tmp/fake-redact.key".into(),
    );
    let (maint, es, _, archive, journal) = build_maint(env);

    let seg_plain = b"{\"text\":\"token SECRET\"}\n";
    let seg_sha = sha256_hex(seg_plain);
    let tool_plain = b"tool SECRET";
    let tool_sha = sha256_hex(tool_plain);
    let seg_name = "sessions/pro-dev/s-remask/g0/000000000000.jsonl.zst";
    let tool_name = "sessions/pro-dev/s-remask/tool-results/t1.zst";
    archive.put_raw(seg_name, FakeArchiveCodec.compress(seg_plain).unwrap());
    archive.put_raw(tool_name, FakeArchiveCodec.compress(tool_plain).unwrap());

    es.insert(
        "memory-session",
        "s-remask",
        json!({
            "session_key": "s-remask",
            "host": "pro-dev",
            "updated_at": "2026-12-19T00:00:00Z",
            "redact_version": "r1",
            "title": "title SECRET",
            "archive_bytes": seg_plain.len(),
            "archive_chunks": [
                { "generation": 0, "offset": 0, "archived": true, "sha256": seg_sha, "bytes": seg_plain.len() },
                { "name": "t1", "sha256": tool_sha, "bytes": tool_plain.len() }
            ]
        }),
    );
    es.insert(
        "memory-session-message",
        "m1",
        json!({
            "session_key": "s-remask",
            "text": "msg SECRET",
            "tool_text": "clean",
            "redact_version": "r1",
            "embedding_status": "ok",
        }),
    );

    let counts = maint.run_once(1_760_000_000.0).await;
    assert_eq!(counts.errors, 0);
    assert_eq!(counts.remasked_sessions, 1);
    assert_eq!(counts.remasked_messages, 1);
    assert_eq!(counts.remasked_objects, 2);

    let msg = es.get("memory-session-message", "m1").unwrap().source;
    assert_eq!(msg["text"], "msg [REDACTED:secret]");
    assert_eq!(msg["embedding_status"], "pending");
    assert_eq!(msg["redact_version"], "r2");

    let sess = es.get("memory-session", "s-remask").unwrap().source;
    assert_eq!(sess["redact_version"], "r2");
    assert_eq!(sess["title"], "title [REDACTED:secret]");
    let new_seg = FakeArchiveCodec
        .decompress(&archive.get_raw(seg_name).unwrap(), 1024)
        .unwrap();
    assert_eq!(sess["archive_bytes"], new_seg.len());
    assert!(
        journal
            .entries
            .lock()
            .unwrap()
            .contains(&(WriteOp::Remask, "s-remask".to_owned()))
    );
}

#[tokio::test]
async fn remask_missing_key_stops_and_counts_error() {
    let (maint, es, _, _, _) = build_maint(Env::new());
    es.insert(
        "memory-session",
        "s-need-key",
        json!({
            "session_key": "s-need-key",
            "host": "pro-dev",
            "updated_at": "2026-12-19T00:00:00Z",
            "redact_version": "r1",
        }),
    );

    let counts = maint.run_once(1_760_000_000.0).await;
    assert_eq!(counts.errors, 1);
    assert_eq!(counts.remask_skipped, 1);
    assert_eq!(counts.remasked_sessions, 0);
}

#[tokio::test]
async fn remask_rollback_on_tamper_conflict_and_put_failure() {
    let mut env = Env::new();
    env.insert(
        "SESSION_REDACT_KEY_FILE".into(),
        "/tmp/fake-redact.key".into(),
    );

    // Case 1 (#38): second chunk tampered after first chunk rewritten -> rolls back first chunk, 0 errors.
    {
        let (maint, es, _, archive, journal) = build_maint(env.clone());
        let seg1 = b"{\"text\":\"one SECRET\"}\n";
        let seg1_raw = FakeArchiveCodec.compress(seg1).unwrap();
        let seg2_raw = FakeArchiveCodec.compress(b"tampered").unwrap();
        let n1 = "sessions/pro-dev/s-tamper/g0/000000000000.jsonl.zst";
        let n2 = "sessions/pro-dev/s-tamper/g0/000000000001.jsonl.zst";
        archive.put_raw(n1, seg1_raw.clone());
        archive.put_raw(n2, seg2_raw);

        es.insert(
            "memory-session",
            "s-tamper",
            json!({
                "session_key": "s-tamper",
                "host": "pro-dev",
                "updated_at": "2026-12-19T00:00:00Z",
                "redact_version": "r1",
                "archive_chunks": [
                    { "generation": 0, "offset": 0, "archived": true, "sha256": sha256_hex(seg1), "bytes": seg1.len() },
                    { "generation": 0, "offset": 1, "archived": true, "sha256": "deadbeef", "bytes": 8 }
                ]
            }),
        );
        let counts = maint.run_once(1_760_000_000.0).await;
        assert_eq!(counts.errors, 0);
        assert_eq!(counts.remasked_sessions, 0);
        assert_eq!(archive.get_raw(n1).unwrap(), seg1_raw);
        assert!(
            journal
                .entries
                .lock()
                .unwrap()
                .contains(&(WriteOp::Rollback, "s-tamper".to_owned()))
        );
    }

    // Case 2 (#38): session doc conflict -> rolls back rewritten archive, 0 errors.
    {
        let (maint, es, store, archive, journal) = build_maint(env.clone());
        store
            .ctrl
            .lock()
            .unwrap()
            .conflict_on_put
            .insert("s-conf".into());
        let seg1 = b"{\"text\":\"one SECRET\"}\n";
        let seg1_raw = FakeArchiveCodec.compress(seg1).unwrap();
        let n1 = "sessions/pro-dev/s-conf/g0/000000000000.jsonl.zst";
        archive.put_raw(n1, seg1_raw.clone());

        es.insert(
            "memory-session",
            "s-conf",
            json!({
                "session_key": "s-conf",
                "host": "pro-dev",
                "updated_at": "2026-12-19T00:00:00Z",
                "redact_version": "r1",
                "archive_chunks": [
                    { "generation": 0, "offset": 0, "archived": true, "sha256": sha256_hex(seg1), "bytes": seg1.len() }
                ]
            }),
        );
        let counts = maint.run_once(1_760_000_000.0).await;
        assert_eq!(counts.errors, 0);
        assert_eq!(counts.remasked_sessions, 0);
        assert_eq!(archive.get_raw(n1).unwrap(), seg1_raw);
        assert!(
            journal
                .entries
                .lock()
                .unwrap()
                .contains(&(WriteOp::Rollback, "s-conf".to_owned()))
        );
    }

    // Case 3 (#38): ArchiveError::Unavailable on second object put -> restores first, counts 1 error.
    {
        let (maint, es, _, archive, journal) = build_maint(env);
        let seg1 = b"{\"text\":\"one SECRET\"}\n";
        let seg2 = b"{\"text\":\"two SECRET\"}\n";
        let seg1_raw = FakeArchiveCodec.compress(seg1).unwrap();
        let seg2_raw = FakeArchiveCodec.compress(seg2).unwrap();
        let n1 = "sessions/pro-dev/s-fail/g0/000000000000.jsonl.zst";
        let n2 = "sessions/pro-dev/s-fail/g0/000000000001.jsonl.zst";
        archive.put_raw(n1, seg1_raw.clone());
        archive.put_raw(n2, seg2_raw.clone());
        {
            let mut st = archive.state.lock().unwrap();
            st.fail_put_on_name = Some(n2.to_owned());
            st.fail_put_remaining = 1;
        }

        es.insert(
            "memory-session",
            "s-fail",
            json!({
                "session_key": "s-fail",
                "host": "pro-dev",
                "updated_at": "2026-12-19T00:00:00Z",
                "redact_version": "r1",
                "archive_chunks": [
                    { "generation": 0, "offset": 0, "archived": true, "sha256": sha256_hex(seg1), "bytes": seg1.len() },
                    { "generation": 0, "offset": 1, "archived": true, "sha256": sha256_hex(seg2), "bytes": seg2.len() }
                ]
            }),
        );
        let counts = maint.run_once(1_760_000_000.0).await;
        assert_eq!(counts.errors, 1);
        assert_eq!(counts.remasked_sessions, 0);
        assert_eq!(archive.get_raw(n1).unwrap(), seg1_raw);
        assert_eq!(archive.get_raw(n2).unwrap(), seg2_raw);
        assert!(
            journal
                .entries
                .lock()
                .unwrap()
                .contains(&(WriteOp::Rollback, "s-fail".to_owned()))
        );
    }
}

#[tokio::test]
async fn archive_disabled_still_expires_and_remasks_without_objects() {
    let now = 1_760_000_000.0;
    let cutoff = now - (365 * DAY_SECS) as f64;
    let mut env = Env::new();
    env.insert(
        "SESSION_REDACT_KEY_FILE".into(),
        "/tmp/fake-redact.key".into(),
    );
    let (maint, es, store, _, _) = build_maint(env);
    store.ctrl.lock().unwrap().archive_mode = ArchiveMode::Disabled;

    es.insert(
        "memory-session",
        "old-no-arch",
        json!({
            "session_key": "old-no-arch",
            "host": "pro-dev",
            "updated_at": format_iso(cutoff - 60.0),
            "redact_version": "r2",
        }),
    );
    es.insert(
        "memory-session",
        "remask-no-arch",
        json!({
            "session_key": "remask-no-arch",
            "host": "pro-dev",
            "updated_at": "2026-12-19T00:00:00Z",
            "redact_version": "r1",
            "title": "t SECRET",
        }),
    );

    let counts = maint.run_once(now).await;
    assert_eq!(counts.errors, 0);
    assert_eq!(counts.expired_sessions, 1);
    assert!(es.get("memory-session", "old-no-arch").is_none());
    assert_eq!(counts.remasked_sessions, 1);
    let sess = es.get("memory-session", "remask-no-arch").unwrap().source;
    assert_eq!(sess["redact_version"], "r2");
    assert_eq!(sess["title"], "t [REDACTED:secret]");
}

#[tokio::test]
async fn remask_put_session_unavailable_rolls_back_and_stats_failure_exits_1() {
    let mut env = Env::new();
    env.insert(
        "SESSION_REDACT_KEY_FILE".into(),
        "/tmp/fake-redact.key".into(),
    );
    let (maint, es, store, archive, _) = build_maint(env);
    store
        .ctrl
        .lock()
        .unwrap()
        .fail_on_put
        .insert("s-esfail".into());
    es.state.lock().unwrap().fail_stats = true;

    let seg1 = b"{\"text\":\"one SECRET\"}\n";
    let seg1_raw = FakeArchiveCodec.compress(seg1).unwrap();
    let n1 = "sessions/pro-dev/s-esfail/g0/000000000000.jsonl.zst";
    archive.put_raw(n1, seg1_raw.clone());
    es.insert(
        "memory-session",
        "s-esfail",
        json!({
            "session_key": "s-esfail",
            "host": "pro-dev",
            "updated_at": "2026-12-19T00:00:00Z",
            "redact_version": "r1",
            "archive_chunks": [
                { "generation": 0, "offset": 0, "archived": true, "sha256": sha256_hex(seg1), "bytes": seg1.len() }
            ]
        }),
    );

    let lock_path = temp_lock_path("esfail");
    let summary = maint
        .run(1_760_000_000.0, lock_path.to_str().unwrap())
        .await;
    assert_eq!(summary.exit_code(), 1);
    if let RunSummary::Done(c) = summary {
        // 1 error from put_session Unavailable + 1 error from record_run stats write failure
        assert_eq!(c.errors, 2);
    } else {
        panic!("expected Done");
    }
    assert_eq!(archive.get_raw(n1).unwrap(), seg1_raw);
}

#[tokio::test]
async fn remask_preserves_unredacted_lines_and_rejects_unroundtrippable_numbers() {
    let mut env = Env::new();
    env.insert(
        "SESSION_REDACT_KEY_FILE".into(),
        "/tmp/fake-redact.key".into(),
    );
    let (maint, es, _, archive, _) = build_maint(env.clone());

    // Line 1 has non-canonical spacing and a large number, no secret -> must be preserved verbatim.
    // Line 2 has a secret -> gets redacted and canonicalized.
    let raw_seg = b"{  \"big\": 123456789012345678901234567890, \"text\": \"clean\"  }\n{\"text\":\"has SECRET\"}\n";
    let seg_name = "sessions/pro-dev/s-pres/g0/000000000000.jsonl.zst";
    archive.put_raw(seg_name, FakeArchiveCodec.compress(raw_seg).unwrap());
    es.insert(
        "memory-session",
        "s-pres",
        json!({
            "session_key": "s-pres",
            "host": "pro-dev",
            "updated_at": "2026-12-19T00:00:00Z",
            "redact_version": "r1",
            "archive_chunks": [
                { "generation": 0, "offset": 0, "archived": true, "sha256": sha256_hex(raw_seg), "bytes": raw_seg.len() }
            ]
        }),
    );

    let counts = maint.run_once(1_760_000_000.0).await;
    assert_eq!(counts.errors, 0);
    let updated = FakeArchiveCodec
        .decompress(&archive.get_raw(seg_name).unwrap(), 4096)
        .unwrap();
    let updated_str = std::str::from_utf8(&updated).unwrap();
    assert!(
        updated_str
            .starts_with("{  \"big\": 123456789012345678901234567890, \"text\": \"clean\"  }\n")
    );
    assert!(updated_str.contains("[REDACTED:secret]"));

    // A line that *needs* redaction AND has a number serde_json cannot round-trip -> error, left unchanged.
    let (maint2, es2, _, archive2, _) = build_maint(env);
    let bad_seg = b"{\"big\": 123456789012345678901234567890, \"text\": \"has SECRET\"}\n";
    let bad_raw = FakeArchiveCodec.compress(bad_seg).unwrap();
    let bad_name = "sessions/pro-dev/s-badnum/g0/000000000000.jsonl.zst";
    archive2.put_raw(bad_name, bad_raw.clone());
    es2.insert(
        "memory-session",
        "s-badnum",
        json!({
            "session_key": "s-badnum",
            "host": "pro-dev",
            "updated_at": "2026-12-19T00:00:00Z",
            "redact_version": "r1",
            "archive_chunks": [
                { "generation": 0, "offset": 0, "archived": true, "sha256": sha256_hex(bad_seg), "bytes": bad_seg.len() }
            ]
        }),
    );
    let counts2 = maint2.run_once(1_760_000_000.0).await;
    assert_eq!(counts2.errors, 1);
    assert_eq!(counts2.remasked_sessions, 0);
    assert_eq!(archive2.get_raw(bad_name).unwrap(), bad_raw);
}

#[tokio::test]
async fn expire_checks_host_before_journal_and_put() {
    let now = 1_760_000_000.0;
    let cutoff = now - (365 * DAY_SECS) as f64;
    let (maint, es, _, _, journal) = build_maint(Env::new());
    es.insert(
        "memory-session",
        "no-host",
        json!({
            "session_key": "no-host",
            "updated_at": format_iso(cutoff - 60.0),
            "redact_version": "r2",
        }),
    );
    let counts = maint.run_once(now).await;
    assert_eq!(counts.errors, 1);
    assert_eq!(counts.expired_sessions, 0);
    assert!(journal.entries.lock().unwrap().is_empty());
    assert!(
        es.get("memory-session", "no-host")
            .unwrap()
            .source
            .get("purged_at")
            .is_none()
    );
}

#[tokio::test]
async fn config_underscores_and_days_overflow() {
    let mut env = Env::new();
    env.insert("SESSION_RETENTION_DAYS".into(), "1_000".into());
    env.insert("SESSION_MARKER_DAYS".into(), "1__0".into());
    let cfg = MaintConfig::from_env(&env);
    assert_eq!(cfg.retention_days, 1000);
    assert_eq!(cfg.marker_days, 30);

    let mut ov_env = Env::new();
    ov_env.insert("SESSION_RETENTION_DAYS".into(), i64::MAX.to_string());
    ov_env.insert("SESSION_MARKER_DAYS".into(), i64::MAX.to_string());
    let (maint, _, _, _, _) = build_maint(ov_env);
    let counts = maint.run_once(1_760_000_000.0).await;
    assert_eq!(counts.errors, 2);
}

#[tokio::test]
async fn failure_switches_unparsable_dates_and_pagination_past_200() {
    // Search failure
    {
        let (maint, es, _, _, _) = build_maint(Env::new());
        es.state.lock().unwrap().fail_search_index = Some("memory-session".into());
        let counts = maint.run_once(1_760_000_000.0).await;
        // retention, markers, remask all fail on memory-session search
        assert_eq!(counts.errors, 3);
    }

    // Bulk failure, bulk conflict, archive get failure
    {
        let mut env = Env::new();
        env.insert(
            "SESSION_REDACT_KEY_FILE".into(),
            "/tmp/fake-redact.key".into(),
        );
        let (maint, es, _, archive, _) = build_maint(env.clone());
        es.state.lock().unwrap().fail_bulk = true;
        es.insert(
            "memory-session",
            "s-bf",
            json!({ "session_key": "s-bf", "host": "pro-dev", "redact_version": "r1" }),
        );
        es.insert(
            "memory-session-message",
            "m-bf",
            json!({ "session_key": "s-bf", "text": "hi", "redact_version": "r1" }),
        );
        assert_eq!(maint.run_once(1_760_000_000.0).await.errors, 1);

        let (maint_c, es_c, _, _, _) = build_maint(env.clone());
        es_c.state
            .lock()
            .unwrap()
            .bulk_conflict_ids
            .insert("m-bc".into());
        es_c.insert(
            "memory-session",
            "s-bc",
            json!({ "session_key": "s-bc", "host": "pro-dev", "redact_version": "r1" }),
        );
        es_c.insert(
            "memory-session-message",
            "m-bc",
            json!({ "session_key": "s-bc", "text": "hi", "redact_version": "r1" }),
        );
        let c = maint_c.run_once(1_760_000_000.0).await;
        assert_eq!(c.errors, 0);
        assert_eq!(c.remasked_sessions, 0);

        let (maint_g, es_g, _, archive_g, _) = build_maint(env);
        archive_g.state.lock().unwrap().fail_get = true;
        es_g.insert(
            "memory-session",
            "s-fg",
            json!({
                "session_key": "s-fg",
                "host": "pro-dev",
                "redact_version": "r1",
                "archive_chunks": [{ "generation": 0, "offset": 0, "archived": true, "sha256": "00", "bytes": 1 }]
            }),
        );
        assert_eq!(maint_g.run_once(1_760_000_000.0).await.errors, 1);
        let _ = archive;
    }

    // Archive list failure
    {
        let now = 1_760_000_000.0;
        let cutoff = now - (365 * DAY_SECS) as f64;
        let (maint, es, _, archive, _) = build_maint(Env::new());
        archive.state.lock().unwrap().fail_list = true;
        es.insert(
            "memory-session",
            "s-fl",
            json!({
                "session_key": "s-fl",
                "host": "pro-dev",
                "updated_at": format_iso(cutoff - 60.0),
                "redact_version": "r2",
            }),
        );
        // 1 error in expire_sessions (list) + 1 error in sweep_markers (list)
        assert_eq!(maint.run_once(now).await.errors, 2);
    }

    // Unparsable updated_at / purged_at & pagination past 200
    {
        let now = 1_760_000_000.0;
        let cutoff = now - (365 * DAY_SECS) as f64;
        let (maint, es, _, _, _) = build_maint(Env::new());
        es.insert(
            "memory-session",
            "bad-upd",
            json!({ "session_key": "bad-upd", "host": "pro-dev", "updated_at": "not-a-ts", "redact_version": "r2" }),
        );
        es.insert(
            "memory-session",
            "bad-purged",
            json!({ "session_key": "bad-purged", "host": "pro-dev", "purged_at": "not-a-ts", "redact_version": "r2" }),
        );
        for i in 0..205 {
            es.insert(
                "memory-session",
                &format!("p-{i:03}"),
                json!({
                    "session_key": format!("p-{i:03}"),
                    "host": "pro-dev",
                    "updated_at": format_iso(cutoff - 60.0),
                    "redact_version": "r2",
                }),
            );
        }
        let counts = maint.run_once(now).await;
        assert_eq!(counts.errors, 0);
        assert_eq!(counts.expired_sessions, 205);
        assert!(es.get("memory-session", "bad-upd").is_some());
        assert!(es.get("memory-session", "bad-purged").is_some());
    }
}
