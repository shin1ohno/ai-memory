//! Core implementation of `sessions::seam::Maintenance` (`C-MAINT-1`).
//!
//! All external I/O goes through the frozen seam traits (`EsBackend`, `SessionStore`,
//! `Redactor`, `ArchiveNames`, `ArchiveCodec`, `SegmentCodec`, `WriteJournal`) so the
//! implementation can be tested deterministically with in-memory fakes.

use std::collections::BTreeSet;
use std::time::Instant;

use contracts::maint as contract_maint;
use memory_core::{EsBackend, EsError, EsRequest, Method};
use serde_json::{Value, json};
use sessions::seam::{
    ARCHIVE_MAX_CHUNK_OUTPUT, ArchiveCodec, ArchiveError, ArchiveNames, BadLine, EMBED_BATCH,
    HmacKey, JournalError, Json, Maintenance, MessageScope, ObjectKind, ObjectStore, PendingEmbed,
    RedactError, Redactor, RunCounts, RunSummary, SegmentCodec, SessionStore, StoreError,
    WriteJournal, WriteOp,
};
use tracing::{error, info, warn};

use crate::config::MaintConfig;
use crate::lock::{LockError, LockGuard};
use crate::util::{
    DAY_SECS, format_iso, has_unroundtrippable_number, parse_iso, sha256_hex, version_num,
};

const SEARCH_PAGE: usize = 200;
const REMASK_MESSAGE_PAGE: usize = 500;
const MAX_PAGES: usize = 500;

/// Maintenance runner parameterized over the seam traits.
pub struct SessionMaint<E, S, R, N, C, SC, J> {
    pub config: MaintConfig,
    pub es: E,
    pub store: S,
    pub redactor: R,
    pub names: N,
    pub codec: C,
    pub segment_codec: SC,
    pub journal: J,
}

#[derive(Debug)]
enum MaintErr {
    Store(StoreError),
    Archive(ArchiveError),
    Redact(RedactError),
    Journal,
    BadLine,
    InvalidData(&'static str),
}

impl MaintErr {
    fn kind(&self) -> &'static str {
        match self {
            MaintErr::Store(StoreError::Unavailable(_)) => "ESUnavailable",
            MaintErr::Store(StoreError::Conflict) => "Conflict",
            MaintErr::Archive(ArchiveError::Unavailable(_)) => "ArchiveUnavailable",
            MaintErr::Archive(ArchiveError::NotFound) => "ArchiveNotFound",
            MaintErr::Archive(ArchiveError::InvalidName(_)) => "InvalidName",
            MaintErr::Archive(ArchiveError::Corrupt(_)) => "ArchiveCorrupt",
            MaintErr::Redact(RedactError::KeyMissing(_)) => "KeyMissing",
            MaintErr::Redact(RedactError::UnsupportedVersion(_)) => "UnsupportedVersion",
            MaintErr::Redact(RedactError::Aborted) => "RedactAborted",
            MaintErr::Journal => "JournalError",
            MaintErr::BadLine => "BadLine",
            MaintErr::InvalidData(k) => k,
        }
    }
}

impl From<StoreError> for MaintErr {
    fn from(e: StoreError) -> Self {
        MaintErr::Store(e)
    }
}

impl From<ArchiveError> for MaintErr {
    fn from(e: ArchiveError) -> Self {
        MaintErr::Archive(e)
    }
}

impl From<RedactError> for MaintErr {
    fn from(e: RedactError) -> Self {
        MaintErr::Redact(e)
    }
}

impl From<JournalError> for MaintErr {
    fn from(_: JournalError) -> Self {
        MaintErr::Journal
    }
}

impl From<BadLine> for MaintErr {
    fn from(_: BadLine) -> Self {
        MaintErr::BadLine
    }
}

struct RunState {
    counts: RunCounts,
}

impl RunState {
    fn new() -> Self {
        Self {
            counts: RunCounts::default(),
        }
    }

    fn err(&mut self, what: &str) {
        self.counts.errors += 1;
        error!(target: "session_maint", "SESSION-MAINT error {what}");
    }
}

impl<E, S, R, N, C, SC, J> Maintenance for SessionMaint<E, S, R, N, C, SC, J>
where
    E: EsBackend,
    S: SessionStore,
    R: Redactor,
    N: ArchiveNames,
    C: ArchiveCodec,
    SC: SegmentCodec,
    J: WriteJournal,
{
    async fn run_once(&self, now: f64) -> RunCounts {
        let started = Instant::now();
        let mut run = RunState::new();
        let (backend, archive_ok) = match self.store.archive() {
            Ok(b) => (b, true),
            Err(_) => {
                run.err("archive misconfigured");
                (None, false)
            }
        };

        if let Err(e) = self
            .expire_sessions(&mut run, now, backend, archive_ok)
            .await
        {
            run.err(&format!("retention {}", e.kind()));
        }
        if let Err(e) = self.sweep_markers(&mut run, now, backend, archive_ok).await {
            run.err(&format!("markers {}", e.kind()));
        }
        if let Err(e) = self.retry_embeddings(&mut run).await {
            run.err(&format!("embeddings {}", e.kind()));
        }
        if let Err(e) = self.remask(&mut run, backend, archive_ok).await {
            run.err(&format!("remask {}", e.kind()));
        }
        if let Err(e) = self.record_run(&run, now, started).await {
            run.err(&format!("record {}", e.kind()));
        }

        run.counts
    }

    async fn run(&self, now: f64, lock_path: &str) -> RunSummary {
        match LockGuard::try_acquire(lock_path) {
            Ok(_guard) => {
                let counts = self.run_once(now).await;
                RunSummary::Done(counts)
            }
            Err(LockError::Held) => {
                info!(target: "session_maint", "SESSION-MAINT another run holds the lock; exiting");
                RunSummary::Locked
            }
            Err(LockError::Io(e)) => {
                error!(target: "session_maint", "SESSION-MAINT lock failed: {e}");
                RunSummary::Done(RunCounts {
                    errors: 1,
                    ..RunCounts::default()
                })
            }
        }
    }
}

impl<E, S, R, N, C, SC, J> SessionMaint<E, S, R, N, C, SC, J>
where
    E: EsBackend,
    S: SessionStore,
    R: Redactor,
    N: ArchiveNames,
    C: ArchiveCodec,
    SC: SegmentCodec,
    J: WriteJournal,
{
    // -----------------------------------------------------------------------
    // ES helpers
    // -----------------------------------------------------------------------

    async fn es_search(
        &self,
        index: &str,
        query: &Json,
        size: usize,
        source: &[&str],
    ) -> Result<Vec<Json>, MaintErr> {
        let req = EsRequest::new(Method::Post, format!("/{index}/_search")).json(json!({
            "query": query,
            "size": size,
            "_source": source,
            "seq_no_primary_term": true,
            "track_total_hits": false,
        }));
        let resp = self
            .es
            .call(req)
            .await
            .map_err(|e| MaintErr::Store(es_err(e)))?;
        if resp.status == 404 {
            return Ok(Vec::new());
        }
        if resp.status != 200 {
            return Err(MaintErr::Store(StoreError::Unavailable(format!(
                "search {index}: {}",
                resp.status
            ))));
        }
        let hits = resp
            .body
            .get("hits")
            .and_then(|h| h.get("hits"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(hits)
    }

    async fn next_page(
        &self,
        index: &str,
        query: &Json,
        source: &[&str],
        size: usize,
        seen: &mut Vec<String>,
        page_num: &mut usize,
    ) -> Result<Option<Vec<Json>>, MaintErr> {
        if *page_num >= MAX_PAGES {
            warn!(target: "session_maint", "SESSION-MAINT page cap reached index={index}");
            return Ok(None);
        }
        let q = if seen.is_empty() {
            query.clone()
        } else {
            json!({
                "bool": {
                    "filter": [query],
                    "must_not": [{"ids": {"values": seen}}],
                }
            })
        };
        let hits = self.es_search(index, &q, size, source).await?;
        if hits.is_empty() {
            return Ok(None);
        }
        *page_num += 1;
        for h in &hits {
            if let Some(id) = h.get("_id").and_then(Value::as_str) {
                seen.push(id.to_owned());
            }
        }
        Ok(Some(hits))
    }

    async fn delete_doc_if(
        &self,
        index: &str,
        doc_id: &str,
        seq: i64,
        term: i64,
    ) -> Result<bool, MaintErr> {
        let req = EsRequest::new(Method::Delete, format!("/{index}/_doc/{doc_id}"))
            .query("if_seq_no", &seq.to_string())
            .query("if_primary_term", &term.to_string());
        let resp = self
            .es
            .call(req)
            .await
            .map_err(|e| MaintErr::Store(es_err(e)))?;
        match resp.status {
            200 | 404 => Ok(true),
            409 => Ok(false),
            status => Err(MaintErr::Store(StoreError::Unavailable(format!(
                "delete doc: {status}"
            )))),
        }
    }

    async fn delete_prefix(
        &self,
        backend: &S::Archive,
        host: &str,
        session_key: &str,
    ) -> Result<u64, MaintErr> {
        let prefix = self
            .names
            .object_name(host, session_key, &ObjectKind::Prefix)?;
        let mut deleted = 0_u64;
        for name in backend.list(&prefix).await? {
            if name.starts_with(&prefix) {
                backend.delete(&name).await?;
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    // -----------------------------------------------------------------------
    // (1) Retention
    // -----------------------------------------------------------------------

    async fn expire_sessions(
        &self,
        run: &mut RunState,
        now: f64,
        backend: Option<&S::Archive>,
        archive_ok: bool,
    ) -> Result<(), MaintErr> {
        let retention_secs = self
            .config
            .retention_days
            .checked_mul(DAY_SECS)
            .ok_or(MaintErr::InvalidData("RetentionDaysOverflow"))?;
        let cutoff_ts = now - retention_secs as f64;
        let query = json!({
            "bool": {
                "filter": [{"range": {"updated_at": {"lt": format_iso(cutoff_ts)}}}],
                "must_not": [{"exists": {"field": "purged_at"}}],
            }
        });
        let mut seen = Vec::new();
        let mut page = 0;
        while let Some(hits) = self
            .next_page(
                &self.config.session_index,
                &query,
                &["session_key"],
                SEARCH_PAGE,
                &mut seen,
                &mut page,
            )
            .await?
        {
            for h in hits {
                let Some(key) = h.get("_id").and_then(Value::as_str) else {
                    continue;
                };
                if let Err(e) = self
                    .expire_one(run, key, cutoff_ts, backend, archive_ok)
                    .await
                {
                    run.err(&format!("expire session={key} {}", e.kind()));
                }
            }
        }
        Ok(())
    }

    async fn expire_one(
        &self,
        run: &mut RunState,
        key: &str,
        cutoff_ts: f64,
        backend: Option<&S::Archive>,
        archive_ok: bool,
    ) -> Result<(), MaintErr> {
        let Some(got) = self.store.get_session(key).await? else {
            return Ok(());
        };
        let updated = got
            .source
            .get("updated_at")
            .and_then(Value::as_str)
            .and_then(parse_iso);
        if self.store.is_purged_doc(&got.source) || updated.is_none_or(|ts| ts >= cutoff_ts) {
            return Ok(());
        }

        let host = if backend.is_some() {
            let h = got
                .source
                .get("host")
                .and_then(Value::as_str)
                .ok_or(MaintErr::InvalidData("MissingHost"))?;
            self.names.object_name(h, key, &ObjectKind::Prefix)?;
            Some(h)
        } else {
            None
        };

        self.journal.record(WriteOp::Expire, key)?;
        let purged = self.store.purged_form(&got.source, "retention");
        match self
            .store
            .put_session(key, &purged, Some((got.seq_no, got.primary_term)))
            .await
        {
            Ok(()) => {}
            Err(StoreError::Conflict) => return Ok(()),
            Err(e) => return Err(MaintErr::Store(e)),
        }
        run.counts.expired_sessions += 1;

        if let (Some(b), Some(h)) = (backend, host) {
            run.counts.expired_objects += self.delete_prefix(b, h, key).await?;
        }
        run.counts.expired_messages += self.store.delete_messages(key, &MessageScope::All).await?;

        if !archive_ok {
            return Ok(());
        }
        if let Some(refreshed) = self.store.get_session(key).await?
            && self.store.is_purged_doc(&refreshed.source)
        {
            let _ = self
                .delete_doc_if(
                    &self.config.session_index,
                    key,
                    refreshed.seq_no,
                    refreshed.primary_term,
                )
                .await?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // (2) Marker sweep
    // -----------------------------------------------------------------------

    async fn sweep_markers(
        &self,
        run: &mut RunState,
        now: f64,
        backend: Option<&S::Archive>,
        archive_ok: bool,
    ) -> Result<(), MaintErr> {
        let marker_secs = self
            .config
            .marker_days
            .checked_mul(DAY_SECS)
            .ok_or(MaintErr::InvalidData("MarkerDaysOverflow"))?;
        let marker_cutoff = now - marker_secs as f64;
        let query = json!({"exists": {"field": "purged_at"}});
        let mut seen = Vec::new();
        let mut page = 0;
        while let Some(hits) = self
            .next_page(
                &self.config.session_index,
                &query,
                &["session_key", "host", "purged_at"],
                SEARCH_PAGE,
                &mut seen,
                &mut page,
            )
            .await?
        {
            for h in hits {
                let Some(key) = h.get("_id").and_then(Value::as_str) else {
                    continue;
                };
                if let Err(e) = self
                    .sweep_one(run, &h, key, marker_cutoff, backend, archive_ok)
                    .await
                {
                    run.err(&format!("sweep marker={key} {}", e.kind()));
                }
            }
        }
        Ok(())
    }

    async fn sweep_one(
        &self,
        run: &mut RunState,
        hit: &Json,
        key: &str,
        marker_cutoff: f64,
        backend: Option<&S::Archive>,
        archive_ok: bool,
    ) -> Result<(), MaintErr> {
        self.journal.record(WriteOp::Sweep, key)?;
        run.counts.markers_swept += 1;
        run.counts.straggler_messages +=
            self.store.delete_messages(key, &MessageScope::All).await?;
        let src = hit.get("_source").unwrap_or(&Value::Null);
        if let Some(b) = backend
            && let Some(host) = src.get("host").and_then(Value::as_str)
            && self.names.is_valid_host(host)
        {
            run.counts.straggler_objects += self.delete_prefix(b, host, key).await?;
        }
        let purged = src
            .get("purged_at")
            .and_then(Value::as_str)
            .and_then(parse_iso);
        if archive_ok
            && let Some(purged_ts) = purged
            && purged_ts < marker_cutoff
            && let (Some(seq), Some(term)) = (
                hit.get("_seq_no").and_then(Value::as_i64),
                hit.get("_primary_term").and_then(Value::as_i64),
            )
            && self
                .delete_doc_if(&self.config.session_index, key, seq, term)
                .await?
        {
            self.store.forget_purged(key);
            run.counts.markers_removed += 1;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // (3) Pending embeddings
    // -----------------------------------------------------------------------

    async fn retry_embeddings(&self, run: &mut RunState) -> Result<(), MaintErr> {
        let max_batches = self.config.embed_batches.max(0) as usize;
        let query = json!({"term": {"embedding_status": "pending"}});
        let mut seen = Vec::new();
        let mut page = 0;
        let mut batch: Vec<PendingEmbed> = Vec::with_capacity(EMBED_BATCH);
        let mut batches = 0_usize;

        while let Some(hits) = self
            .next_page(
                &self.config.message_index,
                &query,
                &["session_key", "text"],
                EMBED_BATCH,
                &mut seen,
                &mut page,
            )
            .await?
        {
            for h in hits {
                let Some(id) = h.get("_id").and_then(Value::as_str) else {
                    continue;
                };
                let Some(seq_no) = h.get("_seq_no").and_then(Value::as_i64) else {
                    continue;
                };
                let src = h.get("_source").unwrap_or(&Value::Null);
                let Some(text) = src.get("text").and_then(Value::as_str) else {
                    continue;
                };
                if text.is_empty() {
                    continue;
                }
                let primary_term = h.get("_primary_term").and_then(Value::as_i64).unwrap_or(1);
                let session_key = src
                    .get("session_key")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                batch.push(PendingEmbed {
                    id: id.to_owned(),
                    seq_no,
                    primary_term,
                    session_key,
                    text: text.to_owned(),
                });
                if batch.len() == EMBED_BATCH {
                    self.embed_batch(run, &batch).await;
                    batch.clear();
                    batches += 1;
                    if batches >= max_batches {
                        return Ok(());
                    }
                }
            }
        }
        if !batch.is_empty() && max_batches > 0 {
            self.embed_batch(run, &batch).await;
        }
        Ok(())
    }

    async fn embed_batch(&self, run: &mut RunState, docs: &[PendingEmbed]) {
        let mut unique_keys = BTreeSet::new();
        for doc in docs {
            unique_keys.insert(doc.session_key.as_str());
        }
        let mut failed_keys = BTreeSet::new();
        for sk in unique_keys {
            if self.journal.record(WriteOp::Embed, sk).is_err() {
                run.err(&format!("embed session={sk} JournalError"));
                failed_keys.insert(sk);
            }
        }
        let allowed: Vec<PendingEmbed> = if failed_keys.is_empty() {
            docs.to_vec()
        } else {
            docs.iter()
                .filter(|d| !failed_keys.contains(d.session_key.as_str()))
                .cloned()
                .collect()
        };
        if allowed.is_empty() {
            return;
        }
        run.counts.embed_attempted += allowed.len() as u64;
        self.store.embed_docs(&allowed).await;
    }

    // -----------------------------------------------------------------------
    // (4) Re-mask after ruleset upgrade
    // -----------------------------------------------------------------------

    async fn remask(
        &self,
        run: &mut RunState,
        backend: Option<&S::Archive>,
        archive_ok: bool,
    ) -> Result<(), MaintErr> {
        let current = self.redactor.ruleset_version();
        let cur_n = version_num(Some(current));
        let query = json!({
            "bool": {
                "must_not": [
                    {"term": {"redact_version": current}},
                    {"exists": {"field": "purged_at"}},
                ]
            }
        });
        let mut key: Option<HmacKey> = None;
        let mut seen = Vec::new();
        let mut page = 0;

        while let Some(hits) = self
            .next_page(
                &self.config.session_index,
                &query,
                &["session_key", "redact_version"],
                SEARCH_PAGE,
                &mut seen,
                &mut page,
            )
            .await?
        {
            for h in hits {
                let src = h.get("_source").unwrap_or(&Value::Null);
                let rv = src.get("redact_version").and_then(Value::as_str);
                if version_num(rv) >= cur_n {
                    continue;
                }
                if key.is_none() {
                    let loaded = self
                        .config
                        .redact_key_file
                        .as_deref()
                        .and_then(|p| self.redactor.load_key(p).ok());
                    let Some(k) = loaded else {
                        run.counts.remask_skipped += 1;
                        run.err("remask needed but SESSION_REDACT_KEY_FILE is unusable");
                        return Ok(());
                    };
                    key = Some(k);
                }
                if !archive_ok {
                    run.counts.remask_skipped += 1;
                    continue;
                }
                let Some(session_key) = h.get("_id").and_then(Value::as_str) else {
                    continue;
                };
                let hmac_key = key.as_ref().expect("checked above");
                match self
                    .remask_one(run, session_key, hmac_key, current, backend)
                    .await
                {
                    Ok(true) => run.counts.remasked_sessions += 1,
                    Ok(false) => {}
                    Err(e) => run.err(&format!("remask session={session_key} {}", e.kind())),
                }
            }
        }
        Ok(())
    }

    async fn remask_messages(
        &self,
        run: &mut RunState,
        session_key: &str,
        key: &HmacKey,
        version: &str,
    ) -> Result<bool, MaintErr> {
        let query = json!({
            "bool": {
                "filter": [{"term": {"session_key": session_key}}],
                "must_not": [{"term": {"redact_version": version}}],
            }
        });
        let mut seen = Vec::new();
        let mut page = 0;
        while let Some(hits) = self
            .next_page(
                &self.config.message_index,
                &query,
                &["text", "tool_text"],
                REMASK_MESSAGE_PAGE,
                &mut seen,
                &mut page,
            )
            .await?
        {
            for h in hits {
                let Some(id) = h.get("_id").and_then(Value::as_str) else {
                    continue;
                };
                let src = h.get("_source").unwrap_or(&Value::Null);
                let mut partial = serde_json::Map::new();
                partial.insert("redact_version".to_owned(), json!(version));
                for field in ["text", "tool_text"] {
                    if let Some(value) = src.get(field).and_then(Value::as_str)
                        && !value.is_empty()
                    {
                        let (masked, _) = self.redactor.redact_text(value, key, version)?;
                        if masked != value {
                            partial.insert(field.to_owned(), json!(masked));
                            if field == "text" {
                                partial.insert("embedding_status".to_owned(), json!("pending"));
                            }
                        }
                    }
                }
                let header = json!({
                    "update": {
                        "_index": self.config.message_index,
                        "_id": id,
                        "if_seq_no": h.get("_seq_no"),
                        "if_primary_term": h.get("_primary_term"),
                    }
                });
                let body = json!({"doc": Value::Object(partial)});
                let ndjson = format!("{header}\n{body}\n");
                let resp = self
                    .es
                    .call(EsRequest::new(Method::Post, "/_bulk").ndjson(ndjson))
                    .await
                    .map_err(|e| MaintErr::Store(es_err(e)))?;
                if resp.status >= 400 {
                    return Err(MaintErr::Store(StoreError::Unavailable(format!(
                        "remask bulk: {}",
                        resp.status
                    ))));
                }
                let item_err = resp
                    .body
                    .get("items")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|it| it.get("update"))
                    .and_then(|u| u.get("error"));
                if item_err.is_some_and(|v| !v.is_null()) {
                    return Ok(false);
                }
                run.counts.remasked_messages += 1;
            }
        }
        Ok(true)
    }

    fn remask_lines(&self, data: &[u8], key: &HmacKey, version: &str) -> Result<Vec<u8>, MaintErr> {
        let text = std::str::from_utf8(data).map_err(|_| MaintErr::InvalidData("InvalidUtf8"))?;
        let mut out = String::new();
        for line in text.split('\n') {
            if line.is_empty() {
                continue;
            }
            let rec: Json =
                serde_json::from_str(line).map_err(|_| MaintErr::InvalidData("InvalidJson"))?;
            let (masked, _) = self.redactor.redact_record(&rec, key, version)?;
            if masked == rec {
                out.push_str(line);
                out.push('\n');
            } else {
                if has_unroundtrippable_number(line) {
                    return Err(MaintErr::InvalidData("UnrepresentableNumber"));
                }
                out.push_str(&self.segment_codec.canonical_line(&masked)?);
                out.push('\n');
            }
        }
        Ok(out.into_bytes())
    }

    async fn remask_one(
        &self,
        run: &mut RunState,
        session_key: &str,
        key: &HmacKey,
        version: &str,
        backend: Option<&S::Archive>,
    ) -> Result<bool, MaintErr> {
        self.journal.record(WriteOp::Remask, session_key)?;
        if !self.remask_messages(run, session_key, key, version).await? {
            return Ok(false);
        }
        let Some(got) = self.store.get_session(session_key).await? else {
            return Ok(false);
        };
        if self.store.is_purged_doc(&got.source) {
            return Ok(false);
        }

        let src = got.source;
        let seq = got.seq_no;
        let term = got.primary_term;
        let mut chunks: Vec<Json> = src
            .get("archive_chunks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut originals: Vec<(String, Vec<u8>)> = Vec::new();
        let mut tampered = false;
        let mut conflict = false;

        let step_result: Result<(), MaintErr> = async {
            if let Some(b) = backend {
                let host = src
                    .get("host")
                    .and_then(Value::as_str)
                    .ok_or(MaintErr::InvalidData("MissingHost"))?;
                for c in &mut chunks {
                    let is_tool = c.get("name").and_then(Value::as_str).is_some();
                    let kind = if let Some(tool_name) = c.get("name").and_then(Value::as_str) {
                        ObjectKind::ToolResult {
                            name: tool_name.to_owned(),
                        }
                    } else if c.get("archived").and_then(Value::as_bool) == Some(true)
                        && c.get("agent_id").is_none()
                    {
                        let generation = c
                            .get("generation")
                            .and_then(Value::as_u64)
                            .ok_or(MaintErr::InvalidData("MissingGeneration"))?;
                        let offset = c
                            .get("offset")
                            .and_then(Value::as_u64)
                            .ok_or(MaintErr::InvalidData("MissingOffset"))?;
                        ObjectKind::Segment { generation, offset }
                    } else {
                        continue;
                    };

                    let name = self.names.object_name(host, session_key, &kind)?;
                    let raw = b.get(&name).await?;
                    let data = self.codec.decompress(&raw, ARCHIVE_MAX_CHUNK_OUTPUT)?;
                    let expected_sha = c.get("sha256").and_then(Value::as_str).unwrap_or("");
                    if sha256_hex(&data) != expected_sha {
                        tampered = true;
                        break;
                    }
                    let new_bytes = if is_tool {
                        let s = std::str::from_utf8(&data)
                            .map_err(|_| MaintErr::InvalidData("InvalidUtf8"))?;
                        let (masked, _) = self.redactor.redact_text(s, key, version)?;
                        masked.into_bytes()
                    } else {
                        self.remask_lines(&data, key, version)?
                    };
                    if new_bytes == data {
                        continue;
                    }
                    originals.push((name.clone(), raw));
                    let compressed = self.codec.compress(&new_bytes)?;
                    b.put(&name, &compressed).await?;
                    if let Some(obj) = c.as_object_mut() {
                        obj.insert("sha256".to_owned(), json!(sha256_hex(&new_bytes)));
                        obj.insert("bytes".to_owned(), json!(new_bytes.len()));
                    }
                    run.counts.remasked_objects += 1;
                }
            }

            if !tampered {
                let mut doc = src
                    .as_object()
                    .cloned()
                    .ok_or(MaintErr::InvalidData("InvalidSessionDoc"))?;
                let has_main_chunk = chunks.iter().any(|c| {
                    c.as_object()
                        .is_some_and(|o| !o.contains_key("name") && !o.contains_key("agent_id"))
                });
                if has_main_chunk && doc.contains_key("archive_bytes") {
                    let total_bytes: u64 = chunks
                        .iter()
                        .filter(|c| {
                            c.as_object().is_some_and(|o| {
                                !o.contains_key("name")
                                    && !o.contains_key("agent_id")
                                    && o.get("archived").and_then(Value::as_bool) == Some(true)
                            })
                        })
                        .filter_map(|c| c.get("bytes").and_then(Value::as_u64))
                        .sum();
                    doc.insert("archive_bytes".to_owned(), json!(total_bytes));
                }
                doc.insert("archive_chunks".to_owned(), Value::Array(chunks));
                if let Some(title) = doc.get("title").and_then(Value::as_str).map(str::to_owned) {
                    let (masked_title, _) = self.redactor.redact_text(&title, key, version)?;
                    doc.insert("title".to_owned(), json!(masked_title));
                }
                doc.insert("redact_version".to_owned(), json!(version));
                self.store
                    .put_session(session_key, &Value::Object(doc), Some((seq, term)))
                    .await?;
            }
            Ok(())
        }
        .await;

        match step_result {
            Ok(()) => {}
            Err(MaintErr::Store(StoreError::Conflict)) => {
                conflict = true;
            }
            Err(err) => {
                if let Some(b) = backend {
                    self.rollback_after_failure(b, &originals, session_key)
                        .await;
                }
                return Err(err);
            }
        }

        if tampered {
            warn!(
                target: "session_maint",
                "SESSION-MAINT remask skipped archive_tampered session={session_key}"
            );
        }
        if tampered || conflict {
            if let Some(b) = backend {
                self.rollback(b, &originals, session_key).await?;
            }
            return Ok(false);
        }
        Ok(true)
    }

    async fn rollback(
        &self,
        backend: &S::Archive,
        originals: &[(String, Vec<u8>)],
        session_key: &str,
    ) -> Result<(), MaintErr> {
        if originals.is_empty() {
            return Ok(());
        }
        let _ = self.journal.record(WriteOp::Rollback, session_key);
        for (name, raw) in originals {
            backend.put(name, raw).await?;
        }
        Ok(())
    }

    async fn rollback_after_failure(
        &self,
        backend: &S::Archive,
        originals: &[(String, Vec<u8>)],
        session_key: &str,
    ) {
        if originals.is_empty() {
            return;
        }
        let _ = self.journal.record(WriteOp::Rollback, session_key);
        let mut failed = 0_usize;
        let mut kind = "";
        for (name, raw) in originals {
            if let Err(e) = backend.put(name, raw).await {
                failed += 1;
                kind = match e {
                    ArchiveError::Unavailable(_) => "ArchiveUnavailable",
                    ArchiveError::NotFound => "ArchiveNotFound",
                    ArchiveError::InvalidName(_) => "InvalidName",
                    ArchiveError::Corrupt(_) => "ArchiveCorrupt",
                };
            }
        }
        if failed > 0 {
            error!(
                target: "session_maint",
                "SESSION-MAINT remask rollback failed session={session_key} objects={failed}/{} kind={kind}; the session reads as archive_tampered until restored",
                originals.len()
            );
        }
    }

    // -----------------------------------------------------------------------
    // (5) Record run
    // -----------------------------------------------------------------------

    async fn record_run(&self, run: &RunState, now: f64, started: Instant) -> Result<(), MaintErr> {
        let doc = json!({
            "written_at": format_iso(now),
            "host": self.config.keeper_host,
            "run_kind": contract_maint::RUN_KIND,
            "expired_deleted": run.counts.expired_sessions,
            "errors": run.counts.errors,
            "loop_lag_ms": started.elapsed().as_secs_f64() * 1000.0,
        });
        let req =
            EsRequest::new(Method::Post, format!("/{}/_doc", self.config.stats_index)).json(doc);
        let resp = self
            .es
            .call(req)
            .await
            .map_err(|e| MaintErr::Store(es_err(e)))?;
        if resp.status >= 400 {
            return Err(MaintErr::Store(StoreError::Unavailable(format!(
                "stats write: {}",
                resp.status
            ))));
        }
        Ok(())
    }
}

fn es_err(err: EsError) -> StoreError {
    StoreError::Unavailable(err.to_string())
}
