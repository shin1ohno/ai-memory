//! Sessions HTTP routes, segment codec, and session store (`sessions_app.py`).
//!
//! Owner: `S-B3` (implements [`crate::seam::SegmentCodec`], [`crate::seam::SessionStore`],
//! and [`crate::seam::SessionsService`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use contracts::{es as contract_es, sessions as contract_sessions};
use flate2::read::GzDecoder;
use memory_core::{Embedder, EsBackend, EsRequest, InputType, Method};
use regex::Regex;
use serde_json::{Map, Number, json};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tracing::{info, warn};

use crate::journal::format_unix_secs_millis;
use crate::seam::{
    ARCHIVE_MAX_CHUNK_OUTPUT, ArchiveCodec, ArchiveConfig, ArchiveError, ArchiveNames, BadLine,
    Caller, EMBED_BATCH, Env, GateDenied, Headers, HttpError, IndexError, Json, MessageScope,
    ObjectKind, ObjectStore, OverBudget, ParseRequest, Parser, PendingEmbed, RedactError, Redactor,
    ScanFailure, ScanOutcome, SegmentCodec, SessionSearch, SessionStore, SessionsGate,
    SessionsRequest, SessionsResponse, SessionsService, Source, StoreError, VersionedDoc,
    WriteJournal, WriteOp,
};

pub const EMBED_TEXT_CAP: usize = 16 * 1024;
pub const SEGMENT_MAX_STRINGS: usize = 200_000;
pub const BLOB_MAX_CHARS: usize = contract_sessions::DECOMPRESSED_MAX;
pub const ARCHIVE_DOWNLOAD_MAX: usize = 512 * 1024 * 1024;
pub const TOOL_RESULTS_MAX_BYTES: usize = 256 * 1024 * 1024;
pub const TOOL_RESULTS_MAX_FILES: usize = 1000;
pub const SEGMENT_CONCURRENCY: usize = 2;
pub const SEGMENT_WAIT_S: Duration = Duration::from_secs(10);
pub const SEGMENT_PER_CALLER: usize = 1;
pub const EMBED_QUEUE_MAX_DOCS: usize = 5000;
pub const DEFAULT_SEGMENT_BUDGET: Duration = Duration::from_secs(2);

fn project_dir_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9-]{1,255}$").expect("valid project_dir regex"))
}

fn agent_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{1,128}$").expect("valid agent_id regex"))
}

fn sha256_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{64}$").expect("valid sha256 regex"))
}

fn is_printable_path(s: &str) -> bool {
    let len = s.chars().count();
    (1..=4096).contains(&len)
        && s.chars()
            .all(|c| !('\x00'..='\x1f').contains(&c) && c != '\x7f')
}

fn sha256_hex(data: &[u8]) -> String {
    let d = digest(&SHA256, data);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Opaque, server-issued session key: `sk_` + lowercase base32(sha256(host\0dir\0sid)[:20]).
pub fn make_session_key(host: &str, project_dir: &str, session_id: &str) -> String {
    let input = format!("{host}\0{project_dir}\0{session_id}");
    let d = digest(&SHA256, input.as_bytes());
    let slice = &d.as_ref()[..20];
    format!("sk_{}", base32_lower_no_pad(slice))
}

fn base32_lower_no_pad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn now_iso() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let s = format_unix_secs_millis(dur.as_secs() as i64, 0);
    // Strip `.000Z` -> `Z` to match Python `%Y-%m-%dT%H:%M:%SZ`.
    format!("{}Z", &s[..19])
}

// ---------------------------------------------------------------------------------------
// SegmentCodec: strict_load, canonical_line, scan_segment
// ---------------------------------------------------------------------------------------

/// Strict JSONL codec enforcing duplicate-key, non-finite constant, lone-surrogate, and
/// depth-64 limits (`sessions_app.py:703-792`).
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultSegmentCodec;

impl SegmentCodec for DefaultSegmentCodec {
    fn strict_load(&self, line: &str) -> Result<(Json, usize), BadLine> {
        let mut parser = StrictJsonParser::new(line);
        parser.skip_ws();
        let val = parser.parse_value(1)?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(BadLine("invalid-json".to_owned()));
        }
        if !val.is_object() {
            return Err(BadLine("not-an-object".to_owned()));
        }
        Ok((val, parser.strings))
    }

    fn canonical_line(&self, rec: &Json) -> Result<String, BadLine> {
        let out = serde_json::to_string(rec).map_err(|_| BadLine("invalid-json".to_owned()))?;
        Ok(out
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029"))
    }

    fn scan_segment<R: Redactor>(
        &self,
        redactor: &R,
        lines: &[String],
        version: &str,
        deadline: Option<Instant>,
    ) -> Result<ScanOutcome, OverBudget> {
        if lines.len() > contract_sessions::SEGMENT_MAX_LINES {
            return Err(OverBudget(contract_sessions::errors::TOO_MANY_LINES));
        }

        let check_deadline = || -> Result<(), OverBudget> {
            if let Some(d) = deadline
                && Instant::now() > d
            {
                return Err(OverBudget("too_expensive"));
            }
            Ok(())
        };

        // Pass 1: strict load of every line and segment totals before any regex runs.
        let mut loaded: Vec<Result<Json, BadLine>> = Vec::with_capacity(lines.len());
        let mut total_strings: usize = 0;
        for line in lines {
            check_deadline()?;
            match self.strict_load(line) {
                Ok((rec, n)) => {
                    total_strings = total_strings.saturating_add(n);
                    if total_strings > SEGMENT_MAX_STRINGS {
                        return Err(OverBudget("too_many_values"));
                    }
                    loaded.push(Ok(rec));
                }
                Err(bad) => loaded.push(Err(bad)),
            }
        }

        // Pass 2: detect + canonicalise.
        let mut bad_lines = Vec::new();
        let mut kinds = BTreeSet::new();
        let mut canonical = Vec::new();
        let mut secret = false;

        for (i, item) in loaded.into_iter().enumerate() {
            check_deadline()?;
            match item {
                Err(bad) => {
                    bad_lines.push(i);
                    kinds.insert(bad.0);
                }
                Ok(rec) => {
                    let mut aborted = false;
                    let mut cb = || {
                        if let Some(d) = deadline
                            && Instant::now() > d
                        {
                            aborted = true;
                            return Err(crate::seam::Aborted);
                        }
                        Ok(())
                    };
                    match redactor.detect_record(&rec, version, Some(&mut cb)) {
                        Ok(hit) if !hit.is_empty() => {
                            bad_lines.push(i);
                            kinds.extend(hit);
                            secret = true;
                        }
                        Ok(_) => match self.canonical_line(&rec) {
                            Ok(c) => canonical.push(c),
                            Err(bad) => {
                                bad_lines.push(i);
                                kinds.insert(bad.0);
                            }
                        },
                        Err(RedactError::Aborted) => {
                            let _ = aborted;
                            return Err(OverBudget("too_expensive"));
                        }
                        Err(RedactError::UnsupportedVersion(_))
                        | Err(RedactError::KeyMissing(_)) => {
                            bad_lines.push(i);
                            kinds.insert("invalid-json".to_owned());
                        }
                    }
                }
            }
        }

        Ok(ScanOutcome {
            bad_lines,
            kinds: kinds.into_iter().collect(),
            canonical,
            failure: if secret {
                ScanFailure::UnmaskedSecret
            } else {
                ScanFailure::InvalidLine
            },
        })
    }
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    strings: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
            strings: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Json, BadLine> {
        if depth > contract_sessions::MAX_RECORD_DEPTH {
            return Err(BadLine("too-deep".to_owned()));
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| BadLine("invalid-json".to_owned()))?;
        match b {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => {
                let s = self.parse_string()?;
                self.strings += 1;
                Ok(Json::String(s))
            }
            b't' => self.parse_literal(b"true", Json::Bool(true)),
            b'f' => self.parse_literal(b"false", Json::Bool(false)),
            b'n' => self.parse_literal(b"null", Json::Null),
            b'N' => self.parse_non_finite(b"NaN"),
            b'I' => self.parse_non_finite(b"Infinity"),
            b'-' => {
                if self.bytes[self.pos..].starts_with(b"-Infinity") {
                    Err(BadLine("non-finite-number".to_owned()))
                } else {
                    self.parse_number()
                }
            }
            b'0'..=b'9' => self.parse_number(),
            _ => Err(BadLine("invalid-json".to_owned())),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: Json) -> Result<Json, BadLine> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(BadLine("invalid-json".to_owned()))
        }
    }

    fn parse_non_finite(&mut self, lit: &[u8]) -> Result<Json, BadLine> {
        if self.bytes[self.pos..].starts_with(lit) {
            Err(BadLine("non-finite-number".to_owned()))
        } else {
            Err(BadLine("invalid-json".to_owned()))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Json, BadLine> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = Map::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(BadLine("invalid-json".to_owned()));
            }
            let key = self.parse_string()?;
            self.strings += 1;
            if map.contains_key(&key) {
                return Err(BadLine("duplicate-key".to_owned()));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(BadLine("invalid-json".to_owned()));
            }
            self.pos += 1;
            let val = self.parse_value(depth + 1)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Object(map));
                }
                _ => return Err(BadLine("invalid-json".to_owned())),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Json, BadLine> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Array(arr));
        }
        loop {
            let val = self.parse_value(depth + 1)?;
            arr.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Array(arr));
                }
                _ => return Err(BadLine("invalid-json".to_owned())),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, BadLine> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| BadLine("invalid-json".to_owned()))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate must be followed by `\u` + low surrogate.
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(BadLine("surrogate".to_owned()));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(BadLine("surrogate".to_owned()));
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| BadLine("surrogate".to_owned()))?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(BadLine("surrogate".to_owned()));
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| BadLine("invalid-json".to_owned()))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(BadLine("invalid-json".to_owned())),
                }
            } else if b < 0x20 {
                return Err(BadLine("invalid-json".to_owned()));
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                // Multi-byte UTF-8 sequence from valid `&str`.
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| BadLine("invalid-json".to_owned()))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| BadLine("invalid-json".to_owned()))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(BadLine("invalid-json".to_owned()))
    }

    fn parse_hex4(&mut self) -> Result<u16, BadLine> {
        if self.pos + 4 > self.bytes.len() {
            return Err(BadLine("invalid-json".to_owned()));
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| BadLine("invalid-json".to_owned()))?;
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BadLine("invalid-json".to_owned()));
        }
        let val = u16::from_str_radix(s, 16).map_err(|_| BadLine("invalid-json".to_owned()))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<Json, BadLine> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(BadLine("invalid-json".to_owned())),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(BadLine("invalid-json".to_owned()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(BadLine("invalid-json".to_owned()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| BadLine("invalid-json".to_owned()))?;
        if !is_float {
            if let Ok(n) = raw.parse::<i64>() {
                return Ok(Json::Number(Number::from(n)));
            }
            if let Ok(n) = raw.parse::<u64>() {
                return Ok(Json::Number(Number::from(n)));
            }
        }
        let f: f64 = raw
            .parse()
            .map_err(|_| BadLine("invalid-json".to_owned()))?;
        Number::from_f64(f)
            .map(Json::Number)
            .ok_or_else(|| BadLine("non-finite-number".to_owned()))
    }
}

// ---------------------------------------------------------------------------------------
// SessionStore implementation
// ---------------------------------------------------------------------------------------

/// [`SessionStore`] backed by `EsBackend`, `Embedder`, `ArchiveConfig`, and `WriteJournal`.
pub struct DefaultSessionStore<E, M, AC, P, J>
where
    E: EsBackend,
    M: Embedder,
    AC: ArchiveConfig,
    P: Parser,
    J: WriteJournal,
{
    es: Arc<E>,
    embedder: Arc<M>,
    archive_config: Arc<AC>,
    parser: Arc<P>,
    journal: Arc<J>,
    env: Env,
    session_index: String,
    message_index: String,
    purged_cache: Mutex<HashSet<String>>,
    embed_lock: AsyncMutex<()>,
    archive_backend: OnceLock<Result<Option<AC::Store>, String>>,
}

impl<E, M, AC, P, J> DefaultSessionStore<E, M, AC, P, J>
where
    E: EsBackend,
    M: Embedder,
    AC: ArchiveConfig,
    P: Parser,
    J: WriteJournal,
{
    pub fn new(
        es: Arc<E>,
        embedder: Arc<M>,
        archive_config: Arc<AC>,
        parser: Arc<P>,
        journal: Arc<J>,
        env: Env,
    ) -> Self {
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
        Self {
            es,
            embedder,
            archive_config,
            parser,
            journal,
            env,
            session_index,
            message_index,
            purged_cache: Mutex::new(HashSet::new()),
            embed_lock: AsyncMutex::new(()),
            archive_backend: OnceLock::new(),
        }
    }

    pub fn session_index(&self) -> &str {
        &self.session_index
    }

    pub fn message_index(&self) -> &str {
        &self.message_index
    }

    pub fn is_cached_purged(&self, session_key: &str) -> bool {
        self.purged_cache
            .lock()
            .expect("purged cache lock")
            .contains(session_key)
    }

    pub fn mark_cached_purged(&self, session_key: &str) {
        self.purged_cache
            .lock()
            .expect("purged cache lock")
            .insert(session_key.to_owned());
    }

    pub fn archive_disabled(&self) -> bool {
        self.archive_config.disabled(&self.env)
    }

    async fn bulk_embed_updates(
        &self,
        updates: &[(&str, i64, i64, Vec<f32>)],
    ) -> Result<(usize, usize, usize), StoreError> {
        let mut ndjson = String::new();
        for (doc_id, seq, term, vec) in updates {
            let meta = json!({
                "update": {
                    "_index": self.message_index,
                    "_id": doc_id,
                    "if_seq_no": seq,
                    "if_primary_term": term
                }
            });
            let body = json!({
                "doc": {
                    "embedding": vec,
                    "embedding_status": "done"
                }
            });
            ndjson.push_str(&meta.to_string());
            ndjson.push('\n');
            ndjson.push_str(&body.to_string());
            ndjson.push('\n');
        }
        let resp = self
            .es
            .call(EsRequest::new(Method::Post, "/_bulk").ndjson(ndjson))
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if resp.status >= 400 {
            return Err(StoreError::Unavailable(format!(
                "bulk update: {}",
                resp.status
            )));
        }
        let mut updated = 0;
        let mut dropped = 0;
        let mut failed = 0;
        if let Some(items) = resp.body.get("items").and_then(Json::as_array) {
            for item in items {
                let Some(meta) = item.get("update") else {
                    continue;
                };
                if meta.get("error").is_none() || meta.get("error").is_some_and(Json::is_null) {
                    updated += 1;
                } else if matches!(meta.get("status").and_then(Json::as_u64), Some(404 | 409)) {
                    dropped += 1;
                } else {
                    failed += 1;
                }
            }
        }
        Ok((updated, dropped, failed))
    }
}

impl<E, M, AC, P, J> SessionStore for DefaultSessionStore<E, M, AC, P, J>
where
    E: EsBackend,
    M: Embedder,
    AC: ArchiveConfig,
    P: Parser,
    J: WriteJournal,
{
    type Archive = AC::Store;

    async fn get_session(&self, session_key: &str) -> Result<Option<VersionedDoc>, StoreError> {
        let resp = self
            .es
            .call(EsRequest::new(
                Method::Get,
                format!("/{}/_doc/{session_key}", self.session_index),
            ))
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        if resp.status == 404 {
            return Ok(None);
        }
        if resp.status != 200 {
            return Err(StoreError::Unavailable(format!(
                "get session: {}",
                resp.status
            )));
        }
        let Some(obj) = resp.body.as_object() else {
            return Err(StoreError::Unavailable(
                "get session: malformed response".to_owned(),
            ));
        };
        if !obj.get("found").and_then(Json::as_bool).unwrap_or(false) {
            return Ok(None);
        }
        let Some(src) = obj.get("_source").filter(|v| v.is_object()).cloned() else {
            return Err(StoreError::Unavailable(
                "get session: malformed response".to_owned(),
            ));
        };
        let Some(seq_no) = obj.get("_seq_no").and_then(Json::as_i64) else {
            return Err(StoreError::Unavailable(
                "get session: malformed response".to_owned(),
            ));
        };
        let Some(primary_term) = obj.get("_primary_term").and_then(Json::as_i64) else {
            return Err(StoreError::Unavailable(
                "get session: malformed response".to_owned(),
            ));
        };
        Ok(Some(VersionedDoc {
            source: src,
            seq_no,
            primary_term,
        }))
    }

    async fn put_session(
        &self,
        session_key: &str,
        doc: &Json,
        cond: Option<(i64, i64)>,
    ) -> Result<(), StoreError> {
        let req = match cond {
            Some((seq, term)) => EsRequest::new(
                Method::Put,
                format!("/{}/_doc/{session_key}", self.session_index),
            )
            .query("if_seq_no", &seq.to_string())
            .query("if_primary_term", &term.to_string())
            .json(doc.clone()),
            None => EsRequest::new(
                Method::Put,
                format!("/{}/_create/{session_key}", self.session_index),
            )
            .json(doc.clone()),
        };
        let resp = self
            .es
            .call(req)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if resp.status == 409 {
            return Err(StoreError::Conflict);
        }
        if resp.status >= 400 {
            return Err(StoreError::Unavailable(format!(
                "put session: {}",
                resp.status
            )));
        }
        Ok(())
    }

    async fn delete_messages(
        &self,
        session_key: &str,
        scope: &MessageScope,
    ) -> Result<u64, StoreError> {
        let mut filters = vec![json!({"term": {"session_key": session_key}})];
        match scope {
            MessageScope::All => {}
            MessageScope::Agent(agent_id) => {
                filters.push(json!({"term": {"agent_id": agent_id}}));
            }
            MessageScope::MainOnly => {
                filters.push(json!({"term": {"is_sidechain": false}}));
            }
        }
        let req = EsRequest::new(
            Method::Post,
            format!("/{}/_delete_by_query", self.message_index),
        )
        .query("conflicts", "proceed")
        .json(json!({"query": {"bool": {"filter": filters}}}));

        let resp = self
            .es
            .call(req)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if resp.status >= 400 {
            return Err(StoreError::Unavailable(format!(
                "delete_by_query: {}",
                resp.status
            )));
        }
        Ok(resp.body.get("deleted").and_then(Json::as_u64).unwrap_or(0))
    }

    async fn embed_docs(&self, docs: &[PendingEmbed]) {
        let _guard = self.embed_lock.lock().await;
        for chunk in docs.chunks(EMBED_BATCH) {
            let batch: Vec<&PendingEmbed> = chunk
                .iter()
                .filter(|d| !self.is_cached_purged(&d.session_key))
                .collect();
            if batch.is_empty() {
                continue;
            }
            let texts: Vec<String> = batch
                .iter()
                .map(|d| self.parser.cap_bytes(&d.text, EMBED_TEXT_CAP))
                .collect();
            let vecs = match self.embedder.embed_batch(&texts, InputType::Document).await {
                Ok(v) if v.len() == batch.len() => v,
                Ok(_) => {
                    warn!("embedding batch size mismatch; leaving docs pending");
                    continue;
                }
                Err(e) => {
                    warn!("embedding batch failed size={} error={}", batch.len(), e);
                    continue;
                }
            };

            // Record WriteOp::Embed per distinct session_key before ES update.
            let mut allowed_keys = HashSet::new();
            for d in &batch {
                if self.is_cached_purged(&d.session_key) {
                    continue;
                }
                if !allowed_keys.contains(&d.session_key) {
                    if self.journal.record(WriteOp::Embed, &d.session_key).is_ok() {
                        allowed_keys.insert(d.session_key.clone());
                    } else {
                        warn!(
                            "write journal failed for embed session={}; leaving pending",
                            d.session_key
                        );
                    }
                }
            }

            let updates: Vec<(&str, i64, i64, Vec<f32>)> = batch
                .into_iter()
                .zip(vecs)
                .filter(|(d, _)| {
                    !self.is_cached_purged(&d.session_key) && allowed_keys.contains(&d.session_key)
                })
                .map(|(d, v)| (d.id.as_str(), d.seq_no, d.primary_term, v))
                .collect();

            if updates.is_empty() {
                continue;
            }
            match self.bulk_embed_updates(&updates).await {
                Ok((_, dropped, failed)) => {
                    if dropped > 0 || failed > 0 {
                        info!("embedding updates dropped={dropped} failed={failed}");
                    }
                }
                Err(e) => {
                    warn!("embedding bulk update failed: {e}");
                }
            }
        }
    }

    fn is_purged_doc(&self, src: &Json) -> bool {
        src.as_object()
            .and_then(|o| o.get("purged_at"))
            .is_some_and(|v| !v.is_null())
    }

    fn purged_form(&self, src: &Json, purged_by: &str) -> Json {
        json!({
            "session_key": src.get("session_key").cloned().unwrap_or(Json::Null),
            "host": src.get("host").cloned().unwrap_or(Json::Null),
            "purged_at": now_iso(),
            "purged_by": purged_by,
        })
    }

    fn forget_purged(&self, session_key: &str) {
        self.purged_cache
            .lock()
            .expect("purged cache lock")
            .remove(session_key);
    }

    fn archive(&self) -> Result<Option<&Self::Archive>, HttpError> {
        let res = self.archive_backend.get_or_init(|| {
            self.archive_config
                .backend_from_env(&self.env)
                .map_err(|e| {
                    warn!("archive misconfigured: {e}");
                    e.0
                })
        });
        match res {
            Ok(opt) => Ok(opt.as_ref()),
            Err(_) => Err(HttpError::new(
                503,
                contract_sessions::errors::ARCHIVE_UNAVAILABLE,
            )),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Bounded admission for CPU-bound segment work (_Slots)
// ---------------------------------------------------------------------------------------

struct SegmentSlots {
    size: usize,
    max_waiters: usize,
    per_caller: usize,
    wait_timeout: Duration,
    state: Mutex<SlotCounts>,
    notify: Notify,
}

struct SlotCounts {
    active: usize,
    waiters: usize,
    by_caller: HashMap<String, usize>,
}

impl SegmentSlots {
    fn new(size: usize, max_waiters: usize, per_caller: usize, wait_timeout: Duration) -> Self {
        Self {
            size,
            max_waiters,
            per_caller,
            wait_timeout,
            state: Mutex::new(SlotCounts {
                active: 0,
                waiters: 0,
                by_caller: HashMap::new(),
            }),
            notify: Notify::new(),
        }
    }

    async fn acquire(self: &Arc<Self>, caller_key: &str) -> Result<SlotGuard, HttpError> {
        {
            let mut s = self.state.lock().expect("slot state poisoned");
            let count = s.by_caller.get(caller_key).copied().unwrap_or(0);
            if count >= self.per_caller {
                return Err(HttpError {
                    status: 503,
                    code: contract_sessions::errors::BUSY.to_owned(),
                    extra: json!({"reason": "caller_concurrency"}),
                });
            }
            s.by_caller.insert(caller_key.to_owned(), count + 1);
            if s.active < self.size {
                s.active += 1;
                return Ok(SlotGuard {
                    slots: Arc::clone(self),
                    caller_key: caller_key.to_owned(),
                });
            }
            if s.waiters >= self.max_waiters {
                release_caller_count(&mut s.by_caller, caller_key);
                return Err(HttpError {
                    status: 503,
                    code: contract_sessions::errors::BUSY.to_owned(),
                    extra: json!({"reason": "queue_full"}),
                });
            }
            s.waiters += 1;
        }

        struct WaitGuard<'a> {
            slots: &'a SegmentSlots,
            caller_key: &'a str,
            active: bool,
        }
        impl Drop for WaitGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    let mut s = self.slots.state.lock().expect("slot state poisoned");
                    s.waiters = s.waiters.saturating_sub(1);
                    release_caller_count(&mut s.by_caller, self.caller_key);
                }
            }
        }

        let mut wait_guard = WaitGuard {
            slots: self,
            caller_key,
            active: true,
        };
        let deadline = Instant::now() + self.wait_timeout;
        loop {
            let notified = self.notify.notified();
            {
                let mut s = self.state.lock().expect("slot state poisoned");
                if s.active < self.size {
                    s.waiters -= 1;
                    s.active += 1;
                    wait_guard.active = false;
                    return Ok(SlotGuard {
                        slots: Arc::clone(self),
                        caller_key: caller_key.to_owned(),
                    });
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(HttpError {
                    status: 503,
                    code: contract_sessions::errors::BUSY.to_owned(),
                    extra: json!({"reason": "wait_timeout"}),
                });
            }
            if tokio::time::timeout(deadline - now, notified)
                .await
                .is_err()
            {
                return Err(HttpError {
                    status: 503,
                    code: contract_sessions::errors::BUSY.to_owned(),
                    extra: json!({"reason": "wait_timeout"}),
                });
            }
        }
    }
}

fn release_caller_count(by_caller: &mut HashMap<String, usize>, key: &str) {
    if let Some(n) = by_caller.get_mut(key) {
        if *n <= 1 {
            by_caller.remove(key);
        } else {
            *n -= 1;
        }
    }
}

struct SlotGuard {
    slots: Arc<SegmentSlots>,
    caller_key: String,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let mut s = self.slots.state.lock().expect("slot state poisoned");
        s.active = s.active.saturating_sub(1);
        release_caller_count(&mut s.by_caller, &self.caller_key);
        self.slots.notify.notify_one();
    }
}

// ---------------------------------------------------------------------------------------
// SessionsService implementation
// ---------------------------------------------------------------------------------------

#[derive(Default)]
struct ServiceCounters {
    unknown_types: BTreeMap<String, u64>,
    rejected_lines: u64,
    ingested_segments: u64,
}

#[derive(Default)]
struct EmbedQueueState {
    queued: usize,
    dropped: usize,
}

/// Complete `/memory/sessions/v1` HTTP service implementing [`SessionsService`].
pub struct DefaultSessionsService<G, P, R, AN, AK, AC, E, M, SS, J>
where
    G: SessionsGate,
    P: Parser,
    R: Redactor,
    AN: ArchiveNames,
    AK: ArchiveCodec,
    AC: ArchiveConfig,
    E: EsBackend,
    M: Embedder,
    SS: SessionSearch,
    J: WriteJournal,
{
    gate: Arc<G>,
    parser: Arc<P>,
    redactor: Arc<R>,
    archive_names: Arc<AN>,
    archive_codec: Arc<AK>,
    es: Arc<E>,
    search: Arc<SS>,
    journal: Arc<J>,
    store: Arc<DefaultSessionStore<E, M, AC, P, J>>,
    codec: DefaultSegmentCodec,
    ready: Arc<AtomicBool>,
    startup_error: Arc<Mutex<String>>,
    startup_started: AtomicBool,
    counters: Mutex<ServiceCounters>,
    embed_state: Arc<Mutex<EmbedQueueState>>,
    session_locks: Mutex<HashMap<String, Weak<AsyncMutex<()>>>>,
    slots: Arc<SegmentSlots>,
    shadow_readonly: bool,
    segment_budget: Duration,
    replicas: u32,
}

impl<G, P, R, AN, AK, AC, E, M, SS, J> DefaultSessionsService<G, P, R, AN, AK, AC, E, M, SS, J>
where
    G: SessionsGate + 'static,
    P: Parser + 'static,
    R: Redactor + 'static,
    AN: ArchiveNames + 'static,
    AK: ArchiveCodec + 'static,
    AC: ArchiveConfig + 'static,
    E: EsBackend + 'static,
    M: Embedder + 'static,
    SS: SessionSearch + 'static,
    J: WriteJournal + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        gate: Arc<G>,
        parser: Arc<P>,
        redactor: Arc<R>,
        archive_names: Arc<AN>,
        archive_codec: Arc<AK>,
        archive_config: Arc<AC>,
        es: Arc<E>,
        embedder: Arc<M>,
        search: Arc<SS>,
        journal: Arc<J>,
        env: Env,
    ) -> Self {
        let store = Arc::new(DefaultSessionStore::new(
            Arc::clone(&es),
            embedder,
            archive_config,
            Arc::clone(&parser),
            Arc::clone(&journal),
            env.clone(),
        ));
        let shadow_readonly = env
            .get("SHADOW_READONLY")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let segment_budget = env
            .get("SESSION_SEGMENT_BUDGET_S")
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0)
            .map(Duration::from_secs_f64)
            .unwrap_or(DEFAULT_SEGMENT_BUDGET);
        let replicas = env
            .get("SESSION_INDEX_REPLICAS")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(1);

        Self {
            gate,
            parser,
            redactor,
            archive_names,
            archive_codec,
            es,
            search,
            journal,
            store,
            codec: DefaultSegmentCodec,
            ready: Arc::new(AtomicBool::new(false)),
            startup_error: Arc::new(Mutex::new("starting".to_owned())),
            startup_started: AtomicBool::new(false),
            counters: Mutex::new(ServiceCounters::default()),
            embed_state: Arc::new(Mutex::new(EmbedQueueState::default())),
            session_locks: Mutex::new(HashMap::new()),
            slots: Arc::new(SegmentSlots::new(
                SEGMENT_CONCURRENCY,
                contract_sessions::SEGMENT_MAX_WAITERS,
                SEGMENT_PER_CALLER,
                SEGMENT_WAIT_S,
            )),
            shadow_readonly,
            segment_budget,
            replicas,
        }
    }

    pub fn set_ready_for_test(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    fn session_lock(&self, session_key: &str) -> Arc<AsyncMutex<()>> {
        let mut map = self.session_locks.lock().expect("session_locks poisoned");
        if let Some(weak) = map.get(session_key)
            && let Some(strong) = weak.upgrade()
        {
            return strong;
        }
        let strong = Arc::new(AsyncMutex::new(()));
        map.insert(session_key.to_owned(), Arc::downgrade(&strong));
        strong
    }

    fn gate_request(&self, req: &SessionsRequest) -> Result<(Caller, String), SessionsResponse> {
        if !self.gate.proxy_secret_configured() {
            return Err(json_err(
                403,
                contract_sessions::errors::GATE_UNCONFIGURED,
                None,
            ));
        }
        let ident = match self.gate.identity(&req.headers) {
            Ok(id) => id,
            Err(GateDenied::Unconfigured) => {
                return Err(json_err(
                    403,
                    contract_sessions::errors::GATE_UNCONFIGURED,
                    None,
                ));
            }
            Err(GateDenied::Unauthenticated) => {
                return Err(json_err(
                    401,
                    contract_sessions::errors::UNAUTHENTICATED,
                    None,
                ));
            }
        };
        if contract_sessions::path_refused(&req.raw_path) {
            return Err(json_err(403, contract_sessions::errors::FORBIDDEN, None));
        }
        let route_path = req.raw_path.split('?').next().unwrap_or("");
        let Some(scope) = contract_sessions::route_scope(&req.method, route_path) else {
            return Err(json_err(403, contract_sessions::errors::FORBIDDEN, None));
        };
        let scope_str = scope_as_str(scope);
        let Some(host) = self.gate.authorize(&ident, scope_str) else {
            warn!(
                "AUDIT sessions_deny route={} client={} grant={}",
                self.gate.audit_token(route_path),
                self.gate.audit_token(&ident.client_id),
                self.gate.audit_token(&ident.grant)
            );
            return Err(json_err(403, contract_sessions::errors::FORBIDDEN, None));
        };
        let caller = Caller {
            sub: ident.sub,
            client_id: ident.client_id,
            grant: ident.grant,
            agent: ident.agent,
            host,
            scope: scope_str.to_owned(),
        };
        Ok((caller, route_path.to_owned()))
    }

    fn require_host(caller: &Caller) -> Result<&str, HttpError> {
        caller
            .host
            .as_deref()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| HttpError::new(403, contract_sessions::errors::HOST_MISMATCH))
    }

    async fn owned_session(
        &self,
        session_key: &str,
        caller: &Caller,
        allow_hostless: bool,
    ) -> Result<VersionedDoc, HttpError> {
        let got = self
            .store
            .get_session(session_key)
            .await
            .map_err(store_err_to_http)?
            .ok_or_else(|| HttpError::new(404, "not_found"))?;
        if caller.host.is_none() && allow_hostless {
            return Ok(got);
        }
        let expected_host = Self::require_host(caller)?;
        let doc_host = got.source.get("host").and_then(Json::as_str);
        if doc_host != Some(expected_host) {
            return Err(HttpError::new(
                403,
                contract_sessions::errors::HOST_MISMATCH,
            ));
        }
        Ok(got)
    }

    async fn purged_now(&self, session_key: &str, expect_exists: bool) -> Result<bool, StoreError> {
        match self.store.get_session(session_key).await? {
            None => {
                if expect_exists {
                    Err(StoreError::Unavailable(
                        "session doc vanished during a write".to_owned(),
                    ))
                } else {
                    Ok(false)
                }
            }
            Some(doc) => {
                if self.store.is_purged_doc(&doc.source) {
                    self.store.mark_cached_purged(session_key);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }

    fn refuse_purged_doc(&self, session_key: &str, src: Option<&Json>) -> Result<(), HttpError> {
        let doc_purged = src.is_some_and(|s| self.store.is_purged_doc(s));
        if doc_purged {
            self.store.mark_cached_purged(session_key);
        }
        if self.store.is_cached_purged(session_key) || doc_purged {
            return Err(HttpError::new(409, contract_sessions::errors::PURGED));
        }
        Ok(())
    }

    async fn put_object_verified(
        &self,
        backend: &AC::Store,
        session_key: &str,
        name: &str,
        data: &[u8],
        expect_exists: bool,
    ) -> Result<(), HttpError> {
        backend
            .put(name, data)
            .await
            .map_err(|_| HttpError::new(503, contract_sessions::errors::ARCHIVE_UNAVAILABLE))?;
        let purged = match self.purged_now(session_key, expect_exists).await {
            Ok(p) => p,
            Err(_) => {
                self.delete_object_quietly(backend, session_key, name).await;
                return Err(HttpError::new(503, "es_unavailable"));
            }
        };
        if purged {
            self.delete_object_quietly(backend, session_key, name).await;
            return Err(HttpError::new(409, contract_sessions::errors::PURGED));
        }
        Ok(())
    }

    async fn delete_object_quietly(&self, backend: &AC::Store, session_key: &str, name: &str) {
        if backend.delete(name).await.is_err() {
            warn!("straggler object left for maint session={session_key}");
        }
    }

    async fn guarded_put_session(
        &self,
        session_key: &str,
        doc: &Json,
        cond: Option<(i64, i64)>,
        doc_ids: &[String],
        archived_obj: Option<(&AC::Store, &str)>,
    ) -> Result<(), HttpError> {
        match self.store.put_session(session_key, doc, cond).await {
            Ok(()) => return Ok(()),
            Err(StoreError::Conflict) => {}
            Err(StoreError::Unavailable(_)) => {
                self.discard_writes(session_key, doc_ids, archived_obj)
                    .await;
                return Err(HttpError::new(503, "es_unavailable"));
            }
        }
        let purged = match self.purged_now(session_key, cond.is_some()).await {
            Ok(p) => p,
            Err(_) => {
                self.discard_writes(session_key, doc_ids, archived_obj)
                    .await;
                return Err(HttpError::new(503, "es_unavailable"));
            }
        };
        if purged {
            self.discard_writes(session_key, doc_ids, archived_obj)
                .await;
            return Err(HttpError::new(409, contract_sessions::errors::PURGED));
        }
        Err(HttpError::new(503, contract_sessions::errors::BUSY))
    }

    async fn discard_writes(
        &self,
        session_key: &str,
        doc_ids: &[String],
        archived_obj: Option<(&AC::Store, &str)>,
    ) {
        if let Err(e) = self.journal.record(WriteOp::Discard, session_key) {
            warn!("write journal failed for discard session={session_key}: {e}");
        }
        if !doc_ids.is_empty() && self.delete_message_ids(doc_ids).await.is_err() {
            warn!("discard message delete incomplete session={session_key}");
        }
        if let Some((backend, name)) = archived_obj {
            self.delete_object_quietly(backend, session_key, name).await;
        }
    }

    async fn delete_message_ids(&self, ids: &[String]) -> Result<(), StoreError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut ndjson = String::new();
        for id in ids {
            let line = json!({
                "delete": {
                    "_index": self.store.message_index(),
                    "_id": id
                }
            });
            ndjson.push_str(&line.to_string());
            ndjson.push('\n');
        }
        let resp = self
            .es
            .call(EsRequest::new(Method::Post, "/_bulk").ndjson(ndjson))
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if resp.status >= 400 {
            return Err(StoreError::Unavailable(format!(
                "bulk delete: {}",
                resp.status
            )));
        }
        Ok(())
    }

    async fn bulk_index_messages(&self, docs: &mut [Json]) -> Result<(), StoreError> {
        if docs.is_empty() {
            return Ok(());
        }
        let mut ndjson = String::new();
        for d in docs.iter() {
            let id = d.get("_id").and_then(Json::as_str).unwrap_or("");
            let action = json!({
                "index": {
                    "_index": self.store.message_index(),
                    "_id": id
                }
            });
            let mut body_map = Map::new();
            if let Some(obj) = d.as_object() {
                for (k, v) in obj {
                    if !k.starts_with('_') {
                        body_map.insert(k.clone(), v.clone());
                    }
                }
            }
            ndjson.push_str(&action.to_string());
            ndjson.push('\n');
            ndjson.push_str(&Json::Object(body_map).to_string());
            ndjson.push('\n');
        }
        let resp = self
            .es
            .call(EsRequest::new(Method::Post, "/_bulk").ndjson(ndjson))
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if resp.status >= 400 {
            return Err(StoreError::Unavailable(format!("bulk: {}", resp.status)));
        }
        if resp
            .body
            .get("errors")
            .and_then(Json::as_bool)
            .unwrap_or(false)
        {
            return Err(StoreError::Unavailable("bulk had errors".to_owned()));
        }
        if let Some(items) = resp.body.get("items").and_then(Json::as_array) {
            for (d, item) in docs.iter_mut().zip(items.iter()) {
                if let Some(meta) = item.get("index")
                    && let Some(obj) = d.as_object_mut()
                {
                    if let Some(seq) = meta.get("_seq_no") {
                        obj.insert("_seq_no".to_owned(), seq.clone());
                    }
                    if let Some(term) = meta.get("_primary_term") {
                        obj.insert("_primary_term".to_owned(), term.clone());
                    }
                }
            }
        }
        Ok(())
    }

    async fn flip_purged(&self, session_key: &str, purged_by: &str) -> Result<Json, HttpError> {
        for _ in 0..10 {
            let got = self
                .store
                .get_session(session_key)
                .await
                .map_err(store_err_to_http)?
                .ok_or_else(|| HttpError::new(404, "not_found"))?;
            if self.store.is_purged_doc(&got.source) {
                self.store.mark_cached_purged(session_key);
                return Ok(got.source);
            }
            let purged = self.store.purged_form(&got.source, purged_by);
            match self
                .store
                .put_session(session_key, &purged, Some((got.seq_no, got.primary_term)))
                .await
            {
                Ok(()) => {
                    self.store.mark_cached_purged(session_key);
                    return Ok(purged);
                }
                Err(StoreError::Conflict) => continue,
                Err(StoreError::Unavailable(_)) => {
                    return Err(HttpError::new(503, "es_unavailable"));
                }
            }
        }
        Err(HttpError::new(503, contract_sessions::errors::BUSY))
    }

    fn schedule_embedding(&self, docs: &[Json]) {
        let pending: Vec<PendingEmbed> = docs
            .iter()
            .filter_map(|d| {
                let text = d.get("text").and_then(Json::as_str)?;
                if text.is_empty() {
                    return None;
                }
                Some(PendingEmbed {
                    id: d.get("_id").and_then(Json::as_str)?.to_owned(),
                    seq_no: d.get("_seq_no").and_then(Json::as_i64)?,
                    primary_term: d.get("_primary_term").and_then(Json::as_i64)?,
                    session_key: d.get("session_key").and_then(Json::as_str)?.to_owned(),
                    text: text.to_owned(),
                })
            })
            .collect();
        if pending.is_empty() {
            return;
        }
        let count = pending.len();
        {
            let mut st = self.embed_state.lock().expect("embed_state poisoned");
            if st.queued + count > EMBED_QUEUE_MAX_DOCS {
                st.dropped += count;
                warn!("embedding queue full: {count} docs left pending");
                return;
            }
            st.queued += count;
        }
        let store = Arc::clone(&self.store);
        let embed_state = Arc::clone(&self.embed_state);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                store.embed_docs(&pending).await;
                let mut st = embed_state.lock().expect("embed_state poisoned");
                st.queued = st.queued.saturating_sub(count);
            });
        } else {
            let mut st = self.embed_state.lock().expect("embed_state poisoned");
            st.queued = st.queued.saturating_sub(count);
        }
    }

    fn record_journal_forward(&self, op: WriteOp, session_key: &str) -> Result<(), HttpError> {
        self.journal.record(op, session_key).map_err(|e| {
            warn!(
                "write journal failed op={} session={session_key}: {e}",
                op.as_str()
            );
            HttpError::new(503, "journal_unavailable")
        })
    }

    // -----------------------------------------------------------------------------------
    // Route handlers
    // -----------------------------------------------------------------------------------

    async fn handle_ingest(
        &self,
        req: &SessionsRequest,
        caller: &Caller,
    ) -> Result<Json, HttpError> {
        let body = parse_json_body(req)?;
        let client = body
            .get("client")
            .and_then(Json::as_object)
            .ok_or_else(|| invalid_req("client/file/segment"))?;
        let f = body
            .get("file")
            .and_then(Json::as_object)
            .ok_or_else(|| invalid_req("client/file/segment"))?;
        let seg = body
            .get("segment")
            .and_then(Json::as_object)
            .ok_or_else(|| invalid_req("client/file/segment"))?;

        let host = Self::require_host(caller)?;
        if client.get("host").and_then(Json::as_str) != Some(host) {
            return Err(HttpError::new(
                403,
                contract_sessions::errors::HOST_MISMATCH,
            ));
        }
        let version = client
            .get("redact_version")
            .and_then(Json::as_str)
            .filter(|v| self.redactor.supports(v))
            .ok_or_else(|| HttpError::new(400, "unsupported_redact_version"))?;

        let session_id = req_str(
            f.get("session_id"),
            "file.session_id",
            Some(|s: &str| self.archive_names.is_valid_session_id(s)),
        )?;
        let project_dir = req_str(
            f.get("project_dir"),
            "file.project_dir",
            Some(|s: &str| project_dir_re().is_match(s)),
        )?;
        let jsonl_path = req_str(
            f.get("jsonl_path"),
            "file.jsonl_path",
            None::<fn(&str) -> bool>,
        )?;

        let source_str = match f.get("source") {
            None => "claude",
            Some(v) => v.as_str().ok_or_else(|| invalid_req("file.source"))?,
        };
        let source = match source_str {
            "claude" => Source::Claude,
            "codex" if project_dir.starts_with("codex-") => Source::Codex,
            "agy" => Source::Agy,
            _ => return Err(invalid_req("file.source")),
        };

        let kind = f
            .get("kind")
            .and_then(Json::as_str)
            .filter(|k| matches!(*k, "main" | "subagent"))
            .ok_or_else(|| invalid_req("file.kind"))?;

        if source == Source::Agy {
            let fmt_ok =
                f.get("source_format").and_then(Json::as_str) == Some(self.parser.agy_format());
            let uuid_ok = self.parser.is_agy_uuid(&session_id);
            let dir_ok = project_dir == format!("agy-{session_id}");
            let path_ok = jsonl_path == format!("agy:{session_id}");
            if !fmt_ok || kind != "main" || !uuid_ok || !dir_ok || !path_ok {
                return Err(invalid_req("file.source_format/namespace"));
            }
        } else if project_dir.starts_with("agy-")
            || jsonl_path.starts_with("agy:")
            || f.get("source_format").and_then(Json::as_str) == Some(self.parser.agy_format())
        {
            return Err(invalid_req("file.source"));
        }

        let agent_id = if kind == "subagent" {
            let aid = req_str(
                f.get("agent_id"),
                "file.agent_id",
                Some(|s: &str| agent_id_re().is_match(s)),
            )?;
            let parent_sid = req_str(
                f.get("parent_session_id"),
                "file.parent_session_id",
                Some(|s: &str| self.archive_names.is_valid_session_id(s)),
            )?;
            if parent_sid != session_id {
                return Err(invalid_req("file.parent_session_id"));
            }
            Some(aid)
        } else {
            None
        };

        let generation = req_u64(seg.get("generation"), "segment.generation", 0)?;
        let offset = req_u64(seg.get("offset"), "segment.offset", 0)?;
        let end_offset = req_u64(seg.get("end_offset"), "segment.end_offset", offset + 1)?;
        let seg_sha = req_str(
            seg.get("sha256"),
            "segment.sha256",
            Some(|s: &str| sha256_re().is_match(s)),
        )?;
        let lines: Vec<String> = seg
            .get("lines")
            .and_then(Json::as_array)
            .filter(|arr| !arr.is_empty() && arr.iter().all(Json::is_string))
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .ok_or_else(|| invalid_req("segment.lines"))?;

        let session_key = make_session_key(host, &project_dir, &session_id);
        let caller_key = caller_slot_key(caller);
        let lock = self.session_lock(&session_key);
        let _guard = lock.lock().await;

        self.refuse_purged_doc(&session_key, None)?;

        // Step 3: strict load + re-scan under admission slot and deadline.
        let scan = {
            let _slot = self.slots.acquire(&caller_key).await?;
            let deadline = Instant::now() + self.segment_budget;
            self.codec
                .scan_segment(&*self.redactor, &lines, version, Some(deadline))
                .map_err(|ob| HttpError::new(413, ob.0))?
        };
        if !scan.bad_lines.is_empty() {
            {
                let mut c = self.counters.lock().expect("counters poisoned");
                c.rejected_lines += scan.bad_lines.len() as u64;
            }
            let code = match scan.failure {
                ScanFailure::UnmaskedSecret => "unmasked_secret",
                ScanFailure::InvalidLine => "invalid_line",
            };
            return Err(HttpError {
                status: 422,
                code: code.to_owned(),
                extra: json!({"lines": scan.bad_lines, "kinds": scan.kinds}),
            });
        }

        let path_secrets = match self
            .redactor
            .detect_text(&jsonl_path, version, BLOB_MAX_CHARS)
        {
            Ok(secrets) => secrets,
            Err(RedactError::Aborted) => return Err(HttpError::new(413, "too_expensive")),
            Err(RedactError::UnsupportedVersion(_)) => {
                return Err(HttpError::new(400, "unsupported_redact_version"));
            }
            Err(RedactError::KeyMissing(_)) => {
                return Err(HttpError::new(500, "redactor_error"));
            }
        };
        if !path_secrets.is_empty() || !is_printable_path(&jsonl_path) {
            return Err(invalid_req("file.jsonl_path"));
        }

        let mut sent = String::new();
        for l in &lines {
            sent.push_str(l);
            sent.push('\n');
        }
        if sha256_hex(sent.as_bytes()) != seg_sha {
            return Err(HttpError::new(
                422,
                contract_sessions::errors::SHA256_MISMATCH,
            ));
        }

        let canonical = scan.canonical;
        {
            let _slot = self.slots.acquire(&caller_key).await?;
            self.parser
                .validate_source_records(&canonical, source)
                .map_err(|e| HttpError {
                    status: 422,
                    code: "invalid_agy_record".to_owned(),
                    extra: json!({"lines": e.lines}),
                })?;
        }

        let mut payload = String::new();
        for l in &canonical {
            payload.push_str(l);
            payload.push('\n');
        }
        let payload_bytes = payload.into_bytes();
        if payload_bytes.len() > ARCHIVE_MAX_CHUNK_OUTPUT {
            return Err(HttpError::new(413, contract_sessions::errors::TOO_LARGE));
        }
        let payload_sha = sha256_hex(&payload_bytes);

        let got = self
            .store
            .get_session(&session_key)
            .await
            .map_err(store_err_to_http)?;
        let (existing, seq_term) = match got {
            Some(v) => (Some(v.source), Some((v.seq_no, v.primary_term))),
            None => (None, None),
        };
        if let Some(ref ex) = existing
            && ex.get("host").and_then(Json::as_str) != Some(host)
        {
            return Err(HttpError::new(
                403,
                contract_sessions::errors::HOST_MISMATCH,
            ));
        }
        self.refuse_purged_doc(&session_key, existing.as_ref())?;

        let chunks: Vec<Json> = existing
            .as_ref()
            .and_then(|e| e.get("archive_chunks"))
            .and_then(Json::as_array)
            .cloned()
            .unwrap_or_default();

        let stream = stream_chunks(&chunks, agent_id.as_deref());
        let cur_gen: i64 = if agent_id.is_none() {
            existing
                .as_ref()
                .and_then(|e| e.get("archive_generation"))
                .and_then(Json::as_i64)
                .unwrap_or(-1)
        } else {
            stream
                .iter()
                .filter_map(|c| c.get("generation").and_then(Json::as_i64))
                .max()
                .unwrap_or(-1)
        };
        let mut seg_chunks: Vec<Json> = stream
            .into_iter()
            .filter(|c| c.get("generation").and_then(Json::as_i64) == Some(cur_gen))
            .cloned()
            .collect();
        let next_expected = seg_chunks
            .iter()
            .filter_map(|c| c.get("end_offset").and_then(Json::as_u64))
            .max()
            .unwrap_or(0);

        let gen_i64 = generation as i64;
        let mut new_generation = false;
        if gen_i64 < cur_gen {
            return Err(HttpError {
                status: 409,
                code: contract_sessions::errors::STALE_GENERATION.to_owned(),
                extra: json!({"expected_offset": 0, "generation": cur_gen}),
            });
        }
        if gen_i64 > cur_gen {
            if offset != 0 {
                return Err(HttpError {
                    status: 409,
                    code: contract_sessions::errors::OFFSET_MISMATCH.to_owned(),
                    extra: json!({"expected_offset": 0}),
                });
            }
            new_generation = true;
            seg_chunks.clear();
        } else if offset != next_expected {
            if seg_chunks
                .iter()
                .any(|c| c.get("offset").and_then(Json::as_u64) == Some(offset))
            {
                seg_chunks.retain(|c| c.get("offset").and_then(Json::as_u64).unwrap_or(0) < offset);
            } else {
                return Err(HttpError {
                    status: 409,
                    code: contract_sessions::errors::OFFSET_MISMATCH.to_owned(),
                    extra: json!({"expected_offset": next_expected}),
                });
            }
        }

        let previous: Vec<&Json> = seg_chunks
            .iter()
            .filter(|c| c.get("offset").and_then(Json::as_u64).unwrap_or(0) < offset)
            .collect();

        let (agy_last_step_idx, mut parsed) = {
            let _slot = self.slots.acquire(&caller_key).await?;
            let agy_idx = if source == Source::Agy {
                let cwd_cands: Option<Vec<String>> = existing
                    .as_ref()
                    .and_then(|e| e.get("cwd_candidates"))
                    .and_then(Json::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_owned))
                            .collect()
                    });
                let last_idx = previous
                    .last()
                    .and_then(|c| c.get("agy_last_step_idx"))
                    .and_then(Json::as_i64)
                    .unwrap_or(-1);
                match self.parser.validate_agy_segment(
                    &canonical,
                    &session_id,
                    offset,
                    cwd_cands.as_deref(),
                    last_idx,
                ) {
                    Ok(idx) => Some(idx),
                    Err(e) => {
                        let mut c = self.counters.lock().expect("counters poisoned");
                        c.rejected_lines += e.lines.len() as u64;
                        return Err(HttpError {
                            status: 422,
                            code: "invalid_agy_record".to_owned(),
                            extra: json!({"lines": e.lines}),
                        });
                    }
                }
            } else {
                None
            };

            let known_ep = existing
                .as_ref()
                .and_then(|e| e.get("entrypoint"))
                .and_then(Json::as_str);
            let known_cwd = existing
                .as_ref()
                .and_then(|e| e.get("cwd"))
                .and_then(Json::as_str);
            let codex_state = previous.last().and_then(|c| c.get("codex_state"));

            let out = self.parser.parse_lines(&ParseRequest {
                session_key: &session_key,
                kind,
                lines: &canonical,
                start_offset: offset,
                host,
                session_id: &session_id,
                agent_id: agent_id.as_deref(),
                known_entrypoint: known_ep,
                redact_version: version,
                known_cwd,
                source,
                codex_state,
            });
            (agy_idx, out)
        };

        {
            let mut c = self.counters.lock().expect("counters poisoned");
            for (k, n) in &parsed.counters.unknown_types {
                *c.unknown_types.entry(k.clone()).or_insert(0) += n;
            }
        }

        // Check archive availability BEFORE recording in the write journal so a 503
        // archive_unavailable does not record a write that never started.
        let mut archive_state = "skipped";
        let mut archived_chunk = false;
        let mut archive_obj_name: Option<String> = None;
        let archive_backend = if kind == "main" {
            let b = self.store.archive()?;
            if b.is_none() && !self.store.archive_disabled() {
                return Err(HttpError::new(
                    503,
                    contract_sessions::errors::ARCHIVE_UNAVAILABLE,
                ));
            }
            b
        } else {
            None
        };

        // Write journal before the first write of the operation.
        self.record_journal_forward(WriteOp::Ingest, &session_key)?;

        let doc_ids: Vec<String> = parsed
            .docs
            .iter()
            .filter_map(|d| d.get("_id").and_then(Json::as_str).map(str::to_owned))
            .collect();

        if let Some(backend) = archive_backend {
            let obj = self
                .archive_names
                .object_name(
                    host,
                    &session_key,
                    &ObjectKind::Segment { generation, offset },
                )
                .map_err(archive_err_to_http)?;
            let compressed = self
                .archive_codec
                .compress(&payload_bytes)
                .map_err(archive_err_to_http)?;
            self.put_object_verified(backend, &session_key, &obj, &compressed, existing.is_some())
                .await?;
            archive_state = "written";
            archived_chunk = true;
            archive_obj_name = Some(obj);
        }

        let archived_ref = archive_backend.zip(archive_obj_name.as_deref());

        let es_write_res: Result<(), StoreError> = async {
            if new_generation && existing.is_some() {
                let scope = match agent_id {
                    Some(ref aid) => MessageScope::Agent(aid.clone()),
                    None => MessageScope::MainOnly,
                };
                self.store.delete_messages(&session_key, &scope).await?;
            }
            self.bulk_index_messages(&mut parsed.docs).await?;
            Ok(())
        }
        .await;

        if let Err(e) = es_write_res {
            let purged = self
                .purged_now(&session_key, existing.is_some())
                .await
                .unwrap_or(true);
            if purged {
                self.discard_writes(&session_key, &doc_ids, archived_ref)
                    .await;
            }
            return Err(store_err_to_http(e));
        }

        let delta = &parsed.delta;
        let mut entry = Map::new();
        entry.insert("generation".to_owned(), json!(generation));
        entry.insert("offset".to_owned(), json!(offset));
        entry.insert("end_offset".to_owned(), json!(end_offset));
        entry.insert("sha256".to_owned(), json!(payload_sha));
        entry.insert("bytes".to_owned(), json!(payload_bytes.len()));
        entry.insert("archived".to_owned(), json!(archived_chunk));
        entry.insert("messages".to_owned(), json!(delta.message_count));
        entry.insert("text_messages".to_owned(), json!(delta.text_message_count));
        entry.insert("tombstones".to_owned(), json!(delta.tombstones));
        if let Some(ref cs) = parsed.codex_state {
            entry.insert("codex_state".to_owned(), cs.clone());
        }
        if let Some(idx) = agy_last_step_idx {
            entry.insert("agy_last_step_idx".to_owned(), json!(idx));
        }
        if let Some(ref aid) = agent_id {
            entry.insert("agent_id".to_owned(), json!(aid));
        }
        seg_chunks.push(Json::Object(entry));
        seg_chunks.sort_by_key(|c| c.get("offset").and_then(Json::as_u64).unwrap_or(0));

        let mut others: Vec<Json> = chunks
            .into_iter()
            .filter(|c| !chunk_in_stream(c, agent_id.as_deref()))
            .collect();

        let doc = if agent_id.is_some() {
            let mut obj = existing
                .as_ref()
                .and_then(Json::as_object)
                .cloned()
                .unwrap_or_else(|| {
                    let mut m = Map::new();
                    m.insert("session_key".to_owned(), json!(session_key));
                    m.insert("session_id".to_owned(), json!(session_id));
                    m.insert("host".to_owned(), json!(host));
                    m.insert("project_dir".to_owned(), json!(project_dir));
                    m.insert("archived".to_owned(), json!(false));
                    m.insert("archive_complete".to_owned(), json!(false));
                    m
                });
            obj.insert("has_subagents".to_owned(), json!(true));
            let mut combined = others;
            combined.extend(seg_chunks);
            obj.insert("archive_chunks".to_owned(), Json::Array(combined));
            if let Some(ref new_u) = delta.updated_at {
                let cur_u = obj.get("updated_at").and_then(Json::as_str).unwrap_or("");
                if new_u.as_str() > cur_u {
                    obj.insert("updated_at".to_owned(), json!(new_u));
                }
            }
            if !obj.contains_key("updated_at") {
                obj.insert("updated_at".to_owned(), json!(now_iso()));
            }
            Json::Object(obj)
        } else {
            if new_generation {
                others.retain(|c| c.get("agent_id").is_some() || c.get("name").is_some());
            }
            let merged = self.parser.merge_session(
                if new_generation {
                    None
                } else {
                    existing.as_ref()
                },
                delta,
                &project_dir,
            );
            let mut obj = merged.as_object().cloned().unwrap_or_default();
            let all_archived = seg_chunks
                .iter()
                .all(|c| c.get("archived").and_then(Json::as_bool).unwrap_or(false));
            let any_tombstones = seg_chunks
                .iter()
                .any(|c| c.get("tombstones").and_then(Json::as_u64).unwrap_or(0) > 0);
            let msg_count: u64 = seg_chunks
                .iter()
                .filter_map(|c| c.get("messages").and_then(Json::as_u64))
                .sum();
            let text_msg_count: u64 = seg_chunks
                .iter()
                .filter_map(|c| c.get("text_messages").and_then(Json::as_u64))
                .sum();
            let archive_bytes: u64 = seg_chunks
                .iter()
                .filter(|c| c.get("archived").and_then(Json::as_bool).unwrap_or(false))
                .filter_map(|c| c.get("bytes").and_then(Json::as_u64))
                .sum();
            let has_subagents = existing
                .as_ref()
                .and_then(|e| e.get("has_subagents"))
                .and_then(Json::as_bool)
                .unwrap_or(false);

            let mut combined = seg_chunks;
            combined.extend(others);

            obj.insert("session_key".to_owned(), json!(session_key));
            obj.insert("session_id".to_owned(), json!(session_id));
            obj.insert("host".to_owned(), json!(host));
            obj.insert("project_dir".to_owned(), json!(project_dir));
            obj.insert("jsonl_path".to_owned(), json!(jsonl_path));
            obj.insert("jsonl_exists".to_owned(), json!(true));
            obj.insert("jsonl_checked_at".to_owned(), json!(now_iso()));
            obj.insert("message_count".to_owned(), json!(msg_count));
            obj.insert("text_message_count".to_owned(), json!(text_msg_count));
            obj.insert("has_subagents".to_owned(), json!(has_subagents));
            obj.insert("archived".to_owned(), json!(all_archived));
            obj.insert(
                "archive_complete".to_owned(),
                json!(source != Source::Agy && all_archived && !any_tombstones),
            );
            obj.insert("archive_generation".to_owned(), json!(generation));
            obj.insert("archive_bytes".to_owned(), json!(archive_bytes));
            obj.insert("archive_chunks".to_owned(), Json::Array(combined));
            obj.insert("redact_version".to_owned(), json!(version));
            if obj
                .get("updated_at")
                .is_none_or(|v| v.is_null() || v.as_str() == Some(""))
            {
                obj.insert("updated_at".to_owned(), json!(now_iso()));
            }
            if let Some(rf) = existing
                .as_ref()
                .and_then(|e| e.get("restored_from"))
                .filter(|v| !v.is_null() && v.as_str() != Some(""))
            {
                obj.insert("restored_from".to_owned(), rf.clone());
            }
            Json::Object(obj)
        };

        self.guarded_put_session(&session_key, &doc, seq_term, &doc_ids, archived_ref)
            .await?;

        {
            let mut c = self.counters.lock().expect("counters poisoned");
            c.ingested_segments += 1;
        }
        self.schedule_embedding(&parsed.docs);

        Ok(json!({
            "session_key": session_key,
            "indexed": parsed.docs.len(),
            "next_offset": end_offset,
            "archive": archive_state,
        }))
    }

    async fn handle_blob(&self, req: &SessionsRequest, caller: &Caller) -> Result<Json, HttpError> {
        let body = parse_json_body(req)?;
        let session_key = self.session_key_param(body.get("session_key").and_then(Json::as_str))?;
        let name = body
            .get("name")
            .and_then(Json::as_str)
            .filter(|n| self.archive_names.is_valid_tool_result_name(n))
            .ok_or_else(|| HttpError::new(400, "invalid_name"))?
            .to_owned();
        let sha = req_str(
            body.get("sha256"),
            "sha256",
            Some(|s: &str| sha256_re().is_match(s)),
        )?;
        let content = body
            .get("content")
            .and_then(Json::as_str)
            .ok_or_else(|| invalid_req("content"))?
            .to_owned();

        let got = self.owned_session(&session_key, caller, false).await?;
        if self.parser.is_agy_session(&got.source) {
            return Err(HttpError::new(409, "unsupported_source"));
        }
        let version = got
            .source
            .get("redact_version")
            .and_then(Json::as_str)
            .unwrap_or_else(|| self.redactor.ruleset_version());

        let existing_blobs = blob_entries(got.source.get("archive_chunks"));
        if existing_blobs.len() >= TOOL_RESULTS_MAX_FILES
            && existing_blobs
                .iter()
                .all(|e| e.get("name").and_then(Json::as_str) != Some(name.as_str()))
        {
            return Err(HttpError::new(413, "too_many_tool_results"));
        }

        let kinds = {
            let _slot = self.slots.acquire(&caller_slot_key(caller)).await?;
            self.redactor
                .detect_text(&content, version, BLOB_MAX_CHARS)
                .map_err(|_| HttpError::new(413, "too_expensive"))?
        };
        if !kinds.is_empty() {
            return Err(HttpError {
                status: 422,
                code: "unmasked_secret".to_owned(),
                extra: json!({"lines": [], "kinds": kinds}),
            });
        }
        if sha256_hex(content.as_bytes()) != sha {
            return Err(HttpError::new(
                400,
                contract_sessions::errors::SHA256_MISMATCH,
            ));
        }

        let Some(backend) = self.store.archive()? else {
            return Ok(json!({"stored": false, "reason": "archive_disabled"}));
        };

        let lock = self.session_lock(&session_key);
        let _guard = lock.lock().await;
        let got = self.owned_session(&session_key, caller, false).await?;
        self.refuse_purged_doc(&session_key, Some(&got.source))?;

        self.record_journal_forward(WriteOp::Blob, &session_key)?;

        let host = got.source.get("host").and_then(Json::as_str).unwrap_or("");
        let obj = self
            .archive_names
            .object_name(
                host,
                &session_key,
                &ObjectKind::ToolResult { name: name.clone() },
            )
            .map_err(archive_err_to_http)?;
        let compressed = self
            .archive_codec
            .compress(content.as_bytes())
            .map_err(archive_err_to_http)?;
        self.put_object_verified(backend, &session_key, &obj, &compressed, true)
            .await?;

        let mut chunks: Vec<Json> = got
            .source
            .get("archive_chunks")
            .and_then(Json::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|c| c.get("name").and_then(Json::as_str) != Some(name.as_str()))
            .collect();
        chunks.push(json!({
            "name": name,
            "sha256": sha,
            "bytes": content.len(),
        }));

        let mut updated_doc = got.source.clone();
        if let Some(m) = updated_doc.as_object_mut() {
            m.insert("archive_chunks".to_owned(), Json::Array(chunks));
        }

        self.guarded_put_session(
            &session_key,
            &updated_doc,
            Some((got.seq_no, got.primary_term)),
            &[],
            Some((backend, &obj)),
        )
        .await?;

        Ok(json!({"stored": true}))
    }

    async fn handle_state(
        &self,
        req: &SessionsRequest,
        caller: &Caller,
    ) -> Result<Json, HttpError> {
        let body = parse_json_body(req)?;
        let session_key = self.session_key_param(body.get("session_key").and_then(Json::as_str))?;
        let exists = body
            .get("jsonl_exists")
            .and_then(Json::as_bool)
            .ok_or_else(|| invalid_req("jsonl_exists"))?;

        let lock = self.session_lock(&session_key);
        let _guard = lock.lock().await;
        let got = self.owned_session(&session_key, caller, false).await?;
        self.refuse_purged_doc(&session_key, Some(&got.source))?;

        self.record_journal_forward(WriteOp::State, &session_key)?;

        let es_req = EsRequest::new(
            Method::Post,
            format!("/{}/_update/{session_key}", self.store.session_index()),
        )
        .query("if_seq_no", &got.seq_no.to_string())
        .query("if_primary_term", &got.primary_term.to_string())
        .json(json!({"doc": {"jsonl_exists": exists, "jsonl_checked_at": now_iso()}}));

        let resp = self
            .es
            .call(es_req)
            .await
            .map_err(|_| HttpError::new(503, "es_unavailable"))?;
        if resp.status == 409 {
            if self
                .purged_now(&session_key, true)
                .await
                .map_err(store_err_to_http)?
            {
                return Err(HttpError::new(409, contract_sessions::errors::PURGED));
            }
            return Err(HttpError::new(503, contract_sessions::errors::BUSY));
        }
        if resp.status >= 400 {
            return Err(HttpError::new(503, "es_unavailable"));
        }
        Ok(json!({"ok": true}))
    }

    async fn handle_search(
        &self,
        req: &SessionsRequest,
        caller: &Caller,
    ) -> Result<Json, HttpError> {
        let body = parse_json_body(req)?;
        self.search
            .search(&*self.es, &*self.store.embedder, &body, caller)
            .await
    }

    async fn handle_preview(
        &self,
        req: &SessionsRequest,
        caller: &Caller,
    ) -> Result<Json, HttpError> {
        let session_key = self.session_key_param(query_param(&req.query, "session_key"))?;
        let q = query_param(&req.query, "q").unwrap_or("");
        let source_format = query_param(&req.query, "source_format");
        self.search
            .preview(&*self.es, &session_key, q, caller, source_format)
            .await
    }

    async fn mark_incomplete(&self, src: &Json, seq: i64, term: i64) -> Result<(), HttpError> {
        if self.shadow_readonly {
            return Ok(());
        }
        let Some(sk) = src.get("session_key").and_then(Json::as_str) else {
            return Ok(());
        };
        self.record_journal_forward(WriteOp::MarkIncomplete, sk)?;
        let req = EsRequest::new(
            Method::Post,
            format!("/{}/_update/{sk}", self.store.session_index()),
        )
        .query("if_seq_no", &seq.to_string())
        .query("if_primary_term", &term.to_string())
        .json(json!({"doc": {"archive_complete": false}}));
        let resp = self
            .es
            .call(req)
            .await
            .map_err(|_| HttpError::new(503, "es_unavailable"))?;
        if resp.status >= 400 && !matches!(resp.status, 404 | 409) {
            return Err(HttpError::new(503, "es_unavailable"));
        }
        Ok(())
    }

    async fn handle_archive(&self, req: &SessionsRequest) -> Result<SessionsResponse, HttpError> {
        let session_key = self.session_key_param(query_param(&req.query, "session_key"))?;
        let got = self
            .store
            .get_session(&session_key)
            .await
            .map_err(store_err_to_http)?
            .ok_or_else(|| HttpError::new(404, "not_found"))?;
        if self.store.is_purged_doc(&got.source) {
            return Err(HttpError::new(404, "not_found"));
        }
        if self.parser.is_agy_session(&got.source) {
            return Err(HttpError::new(409, "unsupported_source"));
        }

        let src = &got.source;
        if !src.get("archived").and_then(Json::as_bool).unwrap_or(false) {
            return Err(HttpError::new(404, "not_archived"));
        }
        if !src
            .get("archive_complete")
            .and_then(Json::as_bool)
            .unwrap_or(false)
        {
            return Err(HttpError::new(
                409,
                contract_sessions::errors::ARCHIVE_INCOMPLETE,
            ));
        }
        let segs = segment_chunks(src.get("archive_chunks"));
        if segs.is_empty() {
            return Err(HttpError::new(404, "not_archived"));
        }
        let generation = segs
            .iter()
            .filter_map(|c| c.get("generation").and_then(Json::as_u64))
            .max()
            .unwrap_or(0);
        let mut gen_segs: Vec<&Json> = segs
            .into_iter()
            .filter(|c| c.get("generation").and_then(Json::as_u64) == Some(generation))
            .collect();
        gen_segs.sort_by_key(|c| c.get("offset").and_then(Json::as_u64).unwrap_or(0));

        let mut expected: u64 = 0;
        for c in &gen_segs {
            let off = c.get("offset").and_then(Json::as_u64).unwrap_or(u64::MAX);
            let archived = c.get("archived").and_then(Json::as_bool).unwrap_or(false);
            if off != expected || !archived {
                self.mark_incomplete(src, got.seq_no, got.primary_term)
                    .await?;
                return Err(HttpError::new(
                    409,
                    contract_sessions::errors::ARCHIVE_INCOMPLETE,
                ));
            }
            expected = c.get("end_offset").and_then(Json::as_u64).unwrap_or(0);
        }

        let backend = self
            .store
            .archive()?
            .ok_or_else(|| HttpError::new(503, contract_sessions::errors::ARCHIVE_UNAVAILABLE))?;
        let host = src.get("host").and_then(Json::as_str).unwrap_or("");
        let mut out = Vec::new();
        for c in &gen_segs {
            let offset = c.get("offset").and_then(Json::as_u64).unwrap_or(0);
            let expected_sha = c.get("sha256").and_then(Json::as_str).unwrap_or("");
            let name = self
                .archive_names
                .object_name(
                    host,
                    &session_key,
                    &ObjectKind::Segment { generation, offset },
                )
                .map_err(archive_err_to_http)?;
            let raw = match backend.get(&name).await {
                Ok(b) => b,
                Err(ArchiveError::NotFound) => {
                    self.mark_incomplete(src, got.seq_no, got.primary_term)
                        .await?;
                    return Err(HttpError::new(
                        409,
                        contract_sessions::errors::ARCHIVE_INCOMPLETE,
                    ));
                }
                Err(e) => return Err(archive_err_to_http(e)),
            };
            let data = self
                .archive_codec
                .decompress(&raw, ARCHIVE_MAX_CHUNK_OUTPUT)
                .map_err(archive_err_to_http)?;
            if sha256_hex(&data) != expected_sha {
                return Err(HttpError::new(
                    409,
                    contract_sessions::errors::ARCHIVE_TAMPERED,
                ));
            }
            out.extend_from_slice(&data);
            if out.len() > ARCHIVE_DOWNLOAD_MAX {
                return Err(HttpError::new(413, contract_sessions::errors::TOO_LARGE));
            }
        }

        let sha = sha256_hex(&out);
        Ok(SessionsResponse {
            status: 200,
            headers: vec![
                ("content-type".to_owned(), "application/x-ndjson".to_owned()),
                ("x-archive-sha256".to_owned(), sha),
            ],
            body: out,
        })
    }

    async fn handle_archive_tool_results(
        &self,
        req: &SessionsRequest,
    ) -> Result<SessionsResponse, HttpError> {
        let session_key = self.session_key_param(query_param(&req.query, "session_key"))?;
        let got = self
            .store
            .get_session(&session_key)
            .await
            .map_err(store_err_to_http)?
            .ok_or_else(|| HttpError::new(404, "not_found"))?;
        if self.store.is_purged_doc(&got.source) {
            return Err(HttpError::new(404, "not_found"));
        }
        if self.parser.is_agy_session(&got.source) {
            return Err(HttpError::new(409, "unsupported_source"));
        }
        let mut entries = blob_entries(got.source.get("archive_chunks"));
        if entries.len() > TOOL_RESULTS_MAX_FILES {
            return Err(HttpError::new(413, contract_sessions::errors::TOO_LARGE));
        }
        entries.sort_by(|a, b| {
            let na = a.get("name").and_then(Json::as_str).unwrap_or("");
            let nb = b.get("name").and_then(Json::as_str).unwrap_or("");
            na.cmp(nb)
        });

        let host = got.source.get("host").and_then(Json::as_str).unwrap_or("");
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            if !entries.is_empty() {
                let backend = self.store.archive()?.ok_or_else(|| {
                    HttpError::new(503, contract_sessions::errors::ARCHIVE_UNAVAILABLE)
                })?;
                let mut total: usize = 0;
                for e in entries {
                    let name = e
                        .get("name")
                        .and_then(Json::as_str)
                        .filter(|n| self.archive_names.is_valid_tool_result_name(n))
                        .ok_or_else(|| {
                            HttpError::new(409, contract_sessions::errors::ARCHIVE_TAMPERED)
                        })?;
                    let expected_sha = e.get("sha256").and_then(Json::as_str).unwrap_or("");
                    let obj = self
                        .archive_names
                        .object_name(
                            host,
                            &session_key,
                            &ObjectKind::ToolResult {
                                name: name.to_owned(),
                            },
                        )
                        .map_err(archive_err_to_http)?;
                    let raw = backend.get(&obj).await.map_err(archive_err_to_http)?;
                    let data = self
                        .archive_codec
                        .decompress(&raw, ARCHIVE_MAX_CHUNK_OUTPUT)
                        .map_err(archive_err_to_http)?;
                    if sha256_hex(&data) != expected_sha {
                        return Err(HttpError::new(
                            409,
                            contract_sessions::errors::ARCHIVE_TAMPERED,
                        ));
                    }
                    total += data.len();
                    if total > TOOL_RESULTS_MAX_BYTES {
                        return Err(HttpError::new(413, contract_sessions::errors::TOO_LARGE));
                    }
                    let mut header = tar::Header::new_gnu();
                    header.set_size(data.len() as u64);
                    header.set_mode(0o600);
                    header.set_cksum();
                    builder
                        .append_data(&mut header, name, data.as_slice())
                        .map_err(|_| HttpError::new(500, "tar_build_failed"))?;
                }
            }
            builder
                .finish()
                .map_err(|_| HttpError::new(500, "tar_build_failed"))?;
        }
        Ok(SessionsResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/x-tar".to_owned())],
            body: tar_buf,
        })
    }

    async fn handle_delete_session(
        &self,
        req: &SessionsRequest,
        caller: &Caller,
    ) -> Result<Json, HttpError> {
        let session_key = self.session_key_param(query_param(&req.query, "session_key"))?;
        let lock = self.session_lock(&session_key);
        let _guard = lock.lock().await;

        let got = self.owned_session(&session_key, caller, true).await?;
        let backend = self.store.archive()?;

        self.record_journal_forward(WriteOp::Purge, &session_key)?;

        // Layer 1: flip the session doc to purged tombstone first (seq-guarded).
        let purged_by = self.gate.audit_token(&caller.agent);
        self.flip_purged(&session_key, &purged_by).await?;

        // Layer 2: delete all archive objects under the session prefix.
        let mut deleted_objects: u64 = 0;
        if let Some(backend) = backend {
            let host = got.source.get("host").and_then(Json::as_str).unwrap_or("");
            let prefix = self
                .archive_names
                .object_name(host, &session_key, &ObjectKind::Prefix)
                .map_err(archive_err_to_http)?;
            let names = backend
                .list(&prefix)
                .await
                .map_err(|_| HttpError::new(503, contract_sessions::errors::ARCHIVE_UNAVAILABLE))?;
            for name in names {
                if name.starts_with(&prefix) {
                    backend.delete(&name).await.map_err(|_| {
                        HttpError::new(503, contract_sessions::errors::ARCHIVE_UNAVAILABLE)
                    })?;
                    deleted_objects += 1;
                }
            }
        }

        // Layer 3: delete message docs.
        let deleted_docs = self
            .store
            .delete_messages(&session_key, &MessageScope::All)
            .await
            .map_err(store_err_to_http)?;

        Ok(json!({
            "deleted_docs": deleted_docs,
            "deleted_objects": deleted_objects,
        }))
    }

    async fn handle_clear_purged(
        &self,
        req: &SessionsRequest,
        caller: &Caller,
    ) -> Result<Json, HttpError> {
        let session_key = self.session_key_param(query_param(&req.query, "session_key"))?;
        let lock = self.session_lock(&session_key);
        let _guard = lock.lock().await;

        let got = self
            .store
            .get_session(&session_key)
            .await
            .map_err(store_err_to_http)?;
        let Some(doc) = got.filter(|d| self.store.is_purged_doc(&d.source)) else {
            self.store.forget_purged(&session_key);
            return Err(HttpError::new(404, "not_purged"));
        };
        if let Some(ref caller_host) = caller.host
            && doc.source.get("host").and_then(Json::as_str) != Some(caller_host.as_str())
        {
            return Err(HttpError::new(
                403,
                contract_sessions::errors::HOST_MISMATCH,
            ));
        }

        self.record_journal_forward(WriteOp::ClearPurged, &session_key)?;

        let es_req = EsRequest::new(
            Method::Delete,
            format!("/{}/_doc/{session_key}", self.store.session_index()),
        )
        .query("if_seq_no", &doc.seq_no.to_string())
        .query("if_primary_term", &doc.primary_term.to_string());
        let resp = self
            .es
            .call(es_req)
            .await
            .map_err(|_| HttpError::new(503, "es_unavailable"))?;
        if resp.status == 409 {
            return Err(HttpError::new(503, contract_sessions::errors::BUSY));
        }
        if !matches!(resp.status, 200 | 404) {
            return Err(HttpError::new(503, "es_unavailable"));
        }
        self.store.forget_purged(&session_key);
        Ok(json!({"cleared": true}))
    }

    async fn handle_status(&self, caller: &Caller) -> Result<Json, HttpError> {
        let ready = self.ready.load(Ordering::Acquire);
        let (unknown_types, rejected_lines) = {
            let c = self.counters.lock().expect("counters poisoned");
            (c.unknown_types.clone(), c.rejected_lines)
        };
        let (queued, dropped) = {
            let st = self.embed_state.lock().expect("embed_state poisoned");
            (st.queued, st.dropped)
        };

        let mut out = json!({
            "schema": {
                "session": contract_es::SCHEMA_SESSION,
                "message": contract_es::SCHEMA_MESSAGE,
            },
            "redact_version": self.redactor.ruleset_version(),
            "parser_version": self.parser.parser_version(),
            "sources": ["claude", "codex", "agy"],
            "source_formats": {"agy": [self.parser.agy_format()]},
            "ready": ready,
            "docs": Json::Null,
            "sessions": Json::Null,
            "pending_embeddings": Json::Null,
            "last_retention_run": Json::Null,
            "caller_host": caller.host,
            "unknown_types": unknown_types,
            "rejected_lines": rejected_lines,
            "embedding_queue": {"queued": queued, "dropped": dropped},
            "search": true,
        });

        if !ready {
            let err_str = self
                .startup_error
                .lock()
                .expect("startup_error poisoned")
                .clone();
            out.as_object_mut()
                .expect("status object")
                .insert("error".to_owned(), json!(err_str));
            return Ok(out);
        }

        if let Ok(docs) = self.count_index(self.store.message_index(), None).await {
            out["docs"] = json!(docs);
        }
        if let Ok(sessions) = self
            .count_index(
                self.store.session_index(),
                Some(json!({"bool": {"must_not": [{"exists": {"field": "purged_at"}}]}})),
            )
            .await
        {
            out["sessions"] = json!(sessions);
        }
        if let Ok(purged) = self
            .count_index(
                self.store.session_index(),
                Some(json!({"exists": {"field": "purged_at"}})),
            )
            .await
        {
            out["purged_markers"] = json!(purged);
        }
        if let Ok(pending) = self
            .count_index(
                self.store.message_index(),
                Some(json!({"term": {"embedding_status": "pending"}})),
            )
            .await
        {
            out["pending_embeddings"] = json!(pending);
        }
        Ok(out)
    }

    async fn count_index(&self, index: &str, query: Option<Json>) -> Result<u64, StoreError> {
        let body = json!({"query": query.unwrap_or_else(|| json!({"match_all": {}}))});
        let resp = self
            .es
            .call(EsRequest::new(Method::Post, format!("/{index}/_count")).json(body))
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if resp.status != 200 {
            return Err(StoreError::Unavailable(format!("count: {}", resp.status)));
        }
        Ok(resp.body.get("count").and_then(Json::as_u64).unwrap_or(0))
    }

    fn session_key_param(&self, val: Option<&str>) -> Result<String, HttpError> {
        val.filter(|s| self.archive_names.is_valid_session_key(s))
            .map(str::to_owned)
            .ok_or_else(|| HttpError::new(400, "invalid_session_key"))
    }
}

impl<G, P, R, AN, AK, AC, E, M, SS, J> SessionsService
    for DefaultSessionsService<G, P, R, AN, AK, AC, E, M, SS, J>
where
    G: SessionsGate + 'static,
    P: Parser + 'static,
    R: Redactor + 'static,
    AN: ArchiveNames + 'static,
    AK: ArchiveCodec + 'static,
    AC: ArchiveConfig + 'static,
    E: EsBackend + 'static,
    M: Embedder + 'static,
    SS: SessionSearch + 'static,
    J: WriteJournal + 'static,
{
    async fn handle(&self, req: SessionsRequest) -> SessionsResponse {
        let (caller, route_path) = match self.gate_request(&req) {
            Ok(v) => v,
            Err(resp) => return resp,
        };

        if !self.ready.load(Ordering::Acquire) && !(req.method == "GET" && route_path == "/status")
        {
            return json_err(503, contract_sessions::errors::INDEX_UNAVAILABLE, None);
        }

        if self.shadow_readonly
            && matches!(
                (req.method.as_str(), route_path.as_str()),
                ("POST", "/ingest")
                    | ("POST", "/blob")
                    | ("POST", "/state")
                    | ("DELETE", "/session")
                    | ("DELETE", "/purged")
            )
        {
            return json_err(403, "shadow_readonly", None);
        }

        let res: Result<SessionsResponse, HttpError> =
            match (req.method.as_str(), route_path.as_str()) {
                ("POST", "/ingest") => self.handle_ingest(&req, &caller).await.map(json_ok),
                ("POST", "/blob") => self.handle_blob(&req, &caller).await.map(json_ok),
                ("POST", "/state") => self.handle_state(&req, &caller).await.map(json_ok),
                ("POST", "/search") => self.handle_search(&req, &caller).await.map(json_ok),
                ("GET", "/preview") => self.handle_preview(&req, &caller).await.map(json_ok),
                ("GET", "/archive") => self.handle_archive(&req).await,
                ("GET", "/archive/tool-results") => self.handle_archive_tool_results(&req).await,
                ("DELETE", "/session") => {
                    self.handle_delete_session(&req, &caller).await.map(json_ok)
                }
                ("DELETE", "/purged") => self.handle_clear_purged(&req, &caller).await.map(json_ok),
                ("GET", "/status") => self.handle_status(&caller).await.map(json_ok),
                _ => Err(HttpError::new(403, contract_sessions::errors::FORBIDDEN)),
            };

        match res {
            Ok(resp) => resp,
            Err(err) => json_err(err.status, &err.code, Some(err.extra)),
        }
    }

    fn index_definitions(&self, replicas: u32) -> BTreeMap<String, (Json, String)> {
        let mut out = BTreeMap::new();
        let (session_def, session_schema) = session_index_definition(Some(replicas));
        let (msg_def, msg_schema) = message_index_definition(Some(replicas));
        out.insert(
            self.store.session_index().to_owned(),
            (session_def, session_schema.to_owned()),
        );
        out.insert(
            self.store.message_index().to_owned(),
            (msg_def, msg_schema.to_owned()),
        );
        out
    }

    async fn ensure_session_indices(&self) -> Result<(), IndexError> {
        let defs = self.index_definitions(self.replicas);
        for (name, (body, expected_schema)) in defs {
            let create_resp = self
                .es
                .call(EsRequest::new(Method::Put, format!("/{name}")).json(body))
                .await
                .map_err(|e| IndexError(format!("create {name}: {e}")))?;

            let ok = matches!(create_resp.status, 200 | 201)
                || (create_resp.status == 400
                    && create_resp
                        .body
                        .to_string()
                        .contains("resource_already_exists_exception"))
                || (create_resp.status == 403 && self.index_exists(&name).await);

            if !ok {
                return Err(IndexError(format!(
                    "create {name}: HTTP {}",
                    create_resp.status
                )));
            }

            let mapping_resp = self
                .es
                .call(EsRequest::new(Method::Get, format!("/{name}/_mapping")))
                .await
                .map_err(|e| IndexError(format!("mapping {name}: {e}")))?;
            if mapping_resp.status != 200 {
                return Err(IndexError(format!(
                    "mapping {name}: HTTP {}",
                    mapping_resp.status
                )));
            }
            let got_schema = mapping_resp
                .body
                .as_object()
                .and_then(|m| m.values().next())
                .and_then(|v| v.get("mappings"))
                .and_then(|m| m.get("_meta"))
                .and_then(|m| m.get("schema"))
                .and_then(Json::as_str);

            if got_schema != Some(expected_schema.as_str()) {
                return Err(IndexError(format!(
                    "{name}: _meta.schema={got_schema:?}, expected {expected_schema:?}"
                )));
            }
        }
        Ok(())
    }

    fn start_background(&self) {
        if self.startup_started.swap(true, Ordering::AcqRel) {
            return;
        }
        if !self.gate.proxy_secret_configured() {
            warn!("SESSIONS gate refuses every request: PROXY_SHARED_SECRET is not set");
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let es = Arc::clone(&self.es);
        let defs = self.index_definitions(self.replicas);
        let ready = Arc::clone(&self.ready);
        let startup_error = Arc::clone(&self.startup_error);

        handle.spawn(async move {
            let mut attempt: u64 = 0;
            loop {
                attempt += 1;
                match ensure_indices_with(&*es, &defs).await {
                    Ok(()) => {
                        *startup_error.lock().expect("startup_error poisoned") = String::new();
                        ready.store(true, Ordering::Release);
                        info!("SESSIONS indices ready");
                        return;
                    }
                    Err(e) => {
                        let msg: String = e.0.chars().take(300).collect();
                        *startup_error.lock().expect("startup_error poisoned") = msg.clone();
                        ready.store(false, Ordering::Release);
                        warn!("SESSIONS indices not ready attempt={attempt} error={msg}");
                    }
                }
                let delay = (30 * attempt).min(300);
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
        });
    }
}

impl<G, P, R, AN, AK, AC, E, M, SS, J> DefaultSessionsService<G, P, R, AN, AK, AC, E, M, SS, J>
where
    G: SessionsGate,
    P: Parser,
    R: Redactor,
    AN: ArchiveNames,
    AK: ArchiveCodec,
    AC: ArchiveConfig,
    E: EsBackend,
    M: Embedder,
    SS: SessionSearch,
    J: WriteJournal,
{
    async fn index_exists(&self, name: &str) -> bool {
        self.es
            .call(EsRequest::new(Method::Head, format!("/{name}")))
            .await
            .is_ok_and(|r| r.status == 200)
    }
}

async fn ensure_indices_with<E: EsBackend>(
    es: &E,
    defs: &BTreeMap<String, (Json, String)>,
) -> Result<(), IndexError> {
    for (name, (body, expected_schema)) in defs {
        let create_resp = es
            .call(EsRequest::new(Method::Put, format!("/{name}")).json(body.clone()))
            .await
            .map_err(|e| IndexError(format!("create {name}: {e}")))?;

        let ok = matches!(create_resp.status, 200 | 201)
            || (create_resp.status == 400
                && create_resp
                    .body
                    .to_string()
                    .contains("resource_already_exists_exception"))
            || (create_resp.status == 403
                && es
                    .call(EsRequest::new(Method::Head, format!("/{name}")))
                    .await
                    .is_ok_and(|r| r.status == 200));

        if !ok {
            return Err(IndexError(format!(
                "create {name}: HTTP {}",
                create_resp.status
            )));
        }

        let mapping_resp = es
            .call(EsRequest::new(Method::Get, format!("/{name}/_mapping")))
            .await
            .map_err(|e| IndexError(format!("mapping {name}: {e}")))?;
        if mapping_resp.status != 200 {
            return Err(IndexError(format!(
                "mapping {name}: HTTP {}",
                mapping_resp.status
            )));
        }
        let got_schema = mapping_resp
            .body
            .as_object()
            .and_then(|m| m.values().next())
            .and_then(|v| v.get("mappings"))
            .and_then(|m| m.get("_meta"))
            .and_then(|m| m.get("schema"))
            .and_then(Json::as_str);

        if got_schema != Some(expected_schema.as_str()) {
            return Err(IndexError(format!(
                "{name}: _meta.schema={got_schema:?}, expected {expected_schema:?}"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Index definitions (mirrors es-indices-v2/memory-session*.json)
// ---------------------------------------------------------------------------------------

fn ja_en_analysis() -> Json {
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

pub fn session_index_definition(replicas: Option<u32>) -> (Json, &'static str) {
    let mut settings = json!({
        "number_of_shards": 1,
        "codec": "best_compression",
        "analysis": ja_en_analysis()
    });
    if let Some(r) = replicas {
        settings
            .as_object_mut()
            .expect("settings object")
            .insert("number_of_replicas".to_owned(), json!(r));
    }
    let body = json!({
        "settings": settings,
        "mappings": {
            "dynamic": "strict",
            "_meta": {"schema": contract_es::SCHEMA_SESSION},
            "properties": {
                "session_key": {"type": "keyword"},
                "session_id": {"type": "keyword"},
                "host": {"type": "keyword"},
                "project_dir": {"type": "keyword"},
                "jsonl_path": {"type": "keyword", "index": false},
                "cwd": {"type": "keyword"},
                "cwd_candidates": {"type": "keyword"},
                "resume_cwd": {"type": "keyword"},
                "resume_cwd_verified": {"type": "boolean"},
                "title": {
                    "type": "text",
                    "analyzer": "ja_en_hybrid",
                    "fields": {"raw": {"type": "keyword", "ignore_above": 256}}
                },
                "title_source": {"type": "keyword"},
                "git_branch": {"type": "keyword"},
                "entrypoint": {"type": "keyword"},
                "interactive": {"type": "boolean"},
                "cc_version": {"type": "keyword"},
                "started_at": {"type": "date"},
                "updated_at": {"type": "date"},
                "message_count": {"type": "integer"},
                "text_message_count": {"type": "integer"},
                "has_subagents": {"type": "boolean"},
                "jsonl_exists": {"type": "boolean"},
                "jsonl_checked_at": {"type": "date"},
                "archived": {"type": "boolean"},
                "archive_complete": {"type": "boolean"},
                "archive_generation": {"type": "integer"},
                "archive_bytes": {"type": "long"},
                "archive_chunks": {"type": "object", "enabled": false},
                "restored_from": {"type": "keyword"},
                "redact_version": {"type": "keyword"},
                "parser_version": {"type": "keyword"},
                "purged_at": {"type": "date"},
                "purged_by": {"type": "keyword"}
            }
        }
    });
    (body, contract_es::SCHEMA_SESSION)
}

pub fn message_index_definition(replicas: Option<u32>) -> (Json, &'static str) {
    let mut settings = json!({
        "number_of_shards": 1,
        "codec": "best_compression",
        "refresh_interval": "1s",
        "analysis": ja_en_analysis()
    });
    if let Some(r) = replicas {
        settings
            .as_object_mut()
            .expect("settings object")
            .insert("number_of_replicas".to_owned(), json!(r));
    }
    let body = json!({
        "settings": settings,
        "mappings": {
            "dynamic": "strict",
            "_meta": {"schema": contract_es::SCHEMA_MESSAGE},
            "_source": {"excludes": ["embedding"]},
            "properties": {
                "session_key": {"type": "keyword"},
                "session_id": {"type": "keyword"},
                "host": {"type": "keyword"},
                "cwd": {"type": "keyword"},
                "interactive": {"type": "boolean"},
                "uuid": {"type": "keyword"},
                "parent_uuid": {"type": "keyword"},
                "message_id": {"type": "keyword"},
                "role": {"type": "keyword"},
                "ts": {"type": "date"},
                "is_sidechain": {"type": "boolean"},
                "agent_id": {"type": "keyword"},
                "text": {"type": "text", "analyzer": "ja_en_hybrid"},
                "tool_text": {"type": "text", "analyzer": "ja_en_hybrid"},
                "tool_names": {"type": "keyword"},
                "embedding": {
                    "type": "dense_vector",
                    "dims": 1024,
                    "similarity": "cosine",
                    "index_options": {"type": "int8_hnsw"}
                },
                "embedding_status": {"type": "keyword"},
                "line_offset": {"type": "long"},
                "redact_version": {"type": "keyword"}
            }
        }
    });
    (body, contract_es::SCHEMA_MESSAGE)
}

// ---------------------------------------------------------------------------------------
// HTTP / body / chunk helpers
// ---------------------------------------------------------------------------------------

fn scope_as_str(s: contract_sessions::Scope) -> &'static str {
    match s {
        contract_sessions::Scope::Ingest => "sessions:ingest",
        contract_sessions::Scope::Read => "sessions:read",
        contract_sessions::Scope::Purge => "sessions:purge",
    }
}

fn json_ok(body: Json) -> SessionsResponse {
    SessionsResponse {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec()),
    }
}

fn json_err(status: u16, code: &str, extra: Option<Json>) -> SessionsResponse {
    let mut map = Map::new();
    map.insert("error".to_owned(), json!(code));
    if let Some(Json::Object(extra_map)) = extra {
        for (k, v) in extra_map {
            map.insert(k, v);
        }
    }
    SessionsResponse {
        status,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(&Json::Object(map)).unwrap_or_else(|_| b"{}".to_vec()),
    }
}

fn header_ci<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn query_param<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn parse_json_body(req: &SessionsRequest) -> Result<Json, HttpError> {
    if let Some(cl) = header_ci(&req.headers, "content-length") {
        let parsed: usize = cl
            .trim()
            .parse()
            .map_err(|_| HttpError::new(400, "bad_content_length"))?;
        if parsed > contract_sessions::WIRE_MAX {
            return Err(HttpError::new(413, contract_sessions::errors::TOO_LARGE));
        }
    }
    if req.body.len() > contract_sessions::WIRE_MAX {
        return Err(HttpError::new(413, contract_sessions::errors::TOO_LARGE));
    }

    let decompressed = if req.body.starts_with(&[0x1f, 0x8b]) {
        gunzip_bounded(&req.body, contract_sessions::DECOMPRESSED_MAX)?
    } else if req.body.len() > contract_sessions::DECOMPRESSED_MAX {
        return Err(HttpError::new(413, contract_sessions::errors::TOO_LARGE));
    } else {
        req.body.clone()
    };

    let val: Json =
        serde_json::from_slice(&decompressed).map_err(|_| HttpError::new(400, "bad_json"))?;
    if !val.is_object() {
        return Err(HttpError::new(400, "bad_json"));
    }
    Ok(val)
}

fn gunzip_bounded(data: &[u8], limit: usize) -> Result<Vec<u8>, HttpError> {
    let mut decoder = GzDecoder::new(data);
    let mut out = Vec::new();
    let mut buf = [0_u8; 8192];
    loop {
        match decoder.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > limit {
                    return Err(HttpError::new(413, contract_sessions::errors::TOO_LARGE));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(_) => return Err(HttpError::new(400, "bad_gzip")),
        }
    }
    Ok(out)
}

fn invalid_req(field: &str) -> HttpError {
    HttpError {
        status: 400,
        code: "invalid_request".to_owned(),
        extra: json!({"field": field}),
    }
}

fn req_str<F>(val: Option<&Json>, field: &str, pred: Option<F>) -> Result<String, HttpError>
where
    F: FnOnce(&str) -> bool,
{
    let s = val
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 4096)
        .ok_or_else(|| invalid_req(field))?;
    if let Some(f) = pred
        && !f(s)
    {
        return Err(invalid_req(field));
    }
    Ok(s.to_owned())
}

fn req_u64(val: Option<&Json>, field: &str, min: u64) -> Result<u64, HttpError> {
    let v = val
        .and_then(Json::as_u64)
        .ok_or_else(|| invalid_req(field))?;
    if v < min {
        return Err(invalid_req(field));
    }
    Ok(v)
}

fn caller_slot_key(caller: &Caller) -> String {
    format!("{}|{}|{}", caller.grant, caller.client_id, caller.sub)
}

fn segment_chunks(chunks: Option<&Json>) -> Vec<&Json> {
    chunks
        .and_then(Json::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|c| c.get("name").is_none() && c.get("agent_id").is_none())
                .collect()
        })
        .unwrap_or_default()
}

fn stream_chunks<'a>(chunks: &'a [Json], agent_id: Option<&str>) -> Vec<&'a Json> {
    match agent_id {
        None => chunks
            .iter()
            .filter(|c| c.get("name").is_none() && c.get("agent_id").is_none())
            .collect(),
        Some(aid) => chunks
            .iter()
            .filter(|c| {
                c.get("name").is_none() && c.get("agent_id").and_then(Json::as_str) == Some(aid)
            })
            .collect(),
    }
}

fn chunk_in_stream(c: &Json, agent_id: Option<&str>) -> bool {
    if c.get("name").is_some() {
        return false;
    }
    match agent_id {
        None => c.get("agent_id").is_none(),
        Some(aid) => c.get("agent_id").and_then(Json::as_str) == Some(aid),
    }
}

fn blob_entries(chunks: Option<&Json>) -> Vec<&Json> {
    chunks
        .and_then(Json::as_array)
        .map(|arr| arr.iter().filter(|c| c.get("name").is_some()).collect())
        .unwrap_or_default()
}

fn store_err_to_http(e: StoreError) -> HttpError {
    match e {
        StoreError::Conflict => HttpError::new(503, contract_sessions::errors::BUSY),
        StoreError::Unavailable(_) => HttpError::new(503, "es_unavailable"),
    }
}

fn archive_err_to_http(e: ArchiveError) -> HttpError {
    match e {
        ArchiveError::NotFound => {
            HttpError::new(409, contract_sessions::errors::ARCHIVE_INCOMPLETE)
        }
        ArchiveError::Unavailable(_) => {
            HttpError::new(503, contract_sessions::errors::ARCHIVE_UNAVAILABLE)
        }
        ArchiveError::Corrupt(_) => {
            HttpError::new(409, contract_sessions::errors::ARCHIVE_TAMPERED)
        }
        ArchiveError::InvalidName(_) => HttpError::new(400, "invalid_name"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{FileWriteJournal, JournalProc, NoopWriteJournal};
    use crate::seam::{
        Aborted, AgyValidationError, ArchiveConfigError, HmacKey, Identity, KindCounts,
        ParseCounters, ParseOutput, SessionDelta,
    };
    use crate::search::{DefaultSessionSearch, is_agy_session_obj};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use memory_core::{EmbedError, EsBody, EsError, EsResponse};
    use std::future::Future;
    use std::io::Write;
    use std::path::PathBuf;

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    // --- Stubs for traits owned by S-B1, S-B2, S-A1 ---

    struct StubGate {
        configured: bool,
        secret: &'static str,
        deny_authz: bool,
        host: Option<String>,
    }

    impl SessionsGate for StubGate {
        fn proxy_secret_configured(&self) -> bool {
            self.configured
        }
        fn identity(&self, headers: &Headers) -> Result<Identity, GateDenied> {
            if !self.configured {
                return Err(GateDenied::Unconfigured);
            }
            if header_ci(headers, "x-proxy-secret") != Some(self.secret) {
                return Err(GateDenied::Unauthenticated);
            }
            Ok(Identity {
                sub: "u1".to_owned(),
                client_id: "c1".to_owned(),
                grant: "authorization_code".to_owned(),
                agent: "u1".to_owned(),
            })
        }
        fn authorize(&self, _ident: &Identity, _scope: &str) -> Option<Option<String>> {
            if self.deny_authz {
                None
            } else {
                Some(self.host.clone())
            }
        }
        fn audit_token(&self, value: &str) -> String {
            value.to_owned()
        }
    }

    struct StubRedactor {
        secret_needle: Option<&'static str>,
    }

    impl Redactor for StubRedactor {
        fn ruleset_version(&self) -> &'static str {
            "r1"
        }
        fn supports(&self, version: &str) -> bool {
            version == "r1"
        }
        fn load_key(&self, _path: &str) -> Result<HmacKey, RedactError> {
            Ok(HmacKey(vec![1, 2, 3]))
        }
        fn redact_text(
            &self,
            text: &str,
            _key: &HmacKey,
            _version: &str,
        ) -> Result<(String, KindCounts), RedactError> {
            Ok((text.to_owned(), BTreeMap::new()))
        }
        fn redact_record(
            &self,
            record: &Json,
            _key: &HmacKey,
            _version: &str,
        ) -> Result<(Json, KindCounts), RedactError> {
            Ok((record.clone(), BTreeMap::new()))
        }
        fn detect_record(
            &self,
            record: &Json,
            _version: &str,
            check: Option<&mut dyn FnMut() -> Result<(), Aborted>>,
        ) -> Result<Vec<String>, RedactError> {
            if let Some(cb) = check
                && cb().is_err()
            {
                return Err(RedactError::Aborted);
            }
            if let Some(needle) = self.secret_needle
                && record.to_string().contains(needle)
            {
                return Ok(vec!["aws_key".to_owned()]);
            }
            Ok(Vec::new())
        }
        fn detect_text(
            &self,
            text: &str,
            _version: &str,
            _max_chars: usize,
        ) -> Result<Vec<String>, RedactError> {
            if let Some(needle) = self.secret_needle
                && text.contains(needle)
            {
                return Ok(vec!["aws_key".to_owned()]);
            }
            Ok(Vec::new())
        }
    }

    struct StubParser;

    impl Parser for StubParser {
        fn parser_version(&self) -> &'static str {
            "p3"
        }
        fn agy_format(&self) -> &'static str {
            "agy-text/1"
        }
        fn is_agy_uuid(&self, value: &str) -> bool {
            value.len() == 36
        }
        fn is_agy_session(&self, src: &Json) -> bool {
            src.as_object().is_some_and(is_agy_session_obj)
        }
        fn validate_source_records(
            &self,
            _lines: &[String],
            _source: Source,
        ) -> Result<(), AgyValidationError> {
            Ok(())
        }
        fn validate_agy_segment(
            &self,
            lines: &[String],
            _session_id: &str,
            _offset: u64,
            _cwd_candidates: Option<&[String]>,
            last_step_idx: i64,
        ) -> Result<i64, AgyValidationError> {
            Ok(last_step_idx + lines.len() as i64)
        }
        fn parse_lines(&self, req: &ParseRequest<'_>) -> ParseOutput {
            let docs: Vec<Json> = req
                .lines
                .iter()
                .enumerate()
                .map(|(i, _)| {
                    json!({
                        "_id": format!("{}:{i}", req.session_key),
                        "session_key": req.session_key,
                        "text": "hello",
                        "embedding_status": "pending",
                    })
                })
                .collect();
            ParseOutput {
                docs,
                delta: SessionDelta {
                    updated_at: Some("2026-12-20T00:00:00Z".to_owned()),
                    message_count: req.lines.len() as u64,
                    text_message_count: req.lines.len() as u64,
                    ..SessionDelta::default()
                },
                counters: ParseCounters::default(),
                codex_state: None,
            }
        }
        fn merge_session(
            &self,
            existing: Option<&Json>,
            delta: &SessionDelta,
            project_dir: &str,
        ) -> Json {
            let mut m = existing
                .and_then(Json::as_object)
                .cloned()
                .unwrap_or_default();
            m.insert("project_dir".to_owned(), json!(project_dir));
            if let Some(ref u) = delta.updated_at {
                m.insert("updated_at".to_owned(), json!(u));
            }
            Json::Object(m)
        }
        fn choose_resume_cwd(&self, _: &[String], _: &str) -> (Option<String>, bool) {
            (None, false)
        }
        fn encode_cwd(&self, cwd: &str) -> String {
            cwd.replace('/', "-")
        }
        fn doc_id(&self, session_key: &str, uuid: &str) -> String {
            format!("{session_key}:{uuid}")
        }
        fn cap_bytes(&self, s: &str, n: usize) -> String {
            s.chars().take(n).collect()
        }
    }

    struct StubArchiveNames;

    impl ArchiveNames for StubArchiveNames {
        fn object_name(
            &self,
            host: &str,
            session_key: &str,
            kind: &ObjectKind,
        ) -> Result<String, ArchiveError> {
            match kind {
                ObjectKind::Prefix => Ok(format!("sessions/{host}/{session_key}/")),
                ObjectKind::Segment { generation, offset } => Ok(format!(
                    "sessions/{host}/{session_key}/g{generation}/{offset:012}.jsonl.zst"
                )),
                ObjectKind::ToolResult { name } => Ok(format!(
                    "sessions/{host}/{session_key}/tool-results/{name}.zst"
                )),
            }
        }
        fn is_valid_host(&self, host: &str) -> bool {
            !host.is_empty()
        }
        fn is_valid_session_id(&self, session_id: &str) -> bool {
            !session_id.is_empty()
        }
        fn is_valid_tool_result_name(&self, name: &str) -> bool {
            !name.is_empty() && !name.contains('/') && !name.contains("..")
        }
        fn is_valid_session_key(&self, session_key: &str) -> bool {
            session_key.starts_with("sk_") && session_key.len() == 35
        }
    }

    struct StubArchiveCodec;

    impl ArchiveCodec for StubArchiveCodec {
        fn compress(&self, data: &[u8]) -> Result<Vec<u8>, ArchiveError> {
            Ok(data.to_vec())
        }
        fn decompress(&self, data: &[u8], max_output: usize) -> Result<Vec<u8>, ArchiveError> {
            if data.len() > max_output {
                return Err(ArchiveError::Corrupt("oversize".to_owned()));
            }
            Ok(data.to_vec())
        }
    }

    #[derive(Default)]
    struct MemObjectStore {
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl ObjectStore for MemObjectStore {
        fn put(
            &self,
            name: &str,
            data: &[u8],
        ) -> impl Future<Output = Result<(), ArchiveError>> + Send {
            self.objects
                .lock()
                .unwrap()
                .insert(name.to_owned(), data.to_vec());
            std::future::ready(Ok(()))
        }
        fn get(&self, name: &str) -> impl Future<Output = Result<Vec<u8>, ArchiveError>> + Send {
            let res = self
                .objects
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .ok_or(ArchiveError::NotFound);
            std::future::ready(res)
        }
        fn delete(&self, name: &str) -> impl Future<Output = Result<(), ArchiveError>> + Send {
            self.objects.lock().unwrap().remove(name);
            std::future::ready(Ok(()))
        }
        fn list(
            &self,
            prefix: &str,
        ) -> impl Future<Output = Result<Vec<String>, ArchiveError>> + Send {
            let names: Vec<String> = self
                .objects
                .lock()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect();
            std::future::ready(Ok(names))
        }
    }

    struct StubArchiveConfig {
        store: Option<Arc<MemObjectStore>>,
        disabled: bool,
    }

    struct SharedMemStore(Arc<MemObjectStore>);

    impl ObjectStore for SharedMemStore {
        fn put(
            &self,
            name: &str,
            data: &[u8],
        ) -> impl Future<Output = Result<(), ArchiveError>> + Send {
            self.0.put(name, data)
        }
        fn get(&self, name: &str) -> impl Future<Output = Result<Vec<u8>, ArchiveError>> + Send {
            self.0.get(name)
        }
        fn delete(&self, name: &str) -> impl Future<Output = Result<(), ArchiveError>> + Send {
            self.0.delete(name)
        }
        fn list(
            &self,
            prefix: &str,
        ) -> impl Future<Output = Result<Vec<String>, ArchiveError>> + Send {
            self.0.list(prefix)
        }
    }

    impl ArchiveConfig for StubArchiveConfig {
        type Store = SharedMemStore;
        fn disabled(&self, _env: &Env) -> bool {
            self.disabled
        }
        fn backend_from_env(&self, _env: &Env) -> Result<Option<Self::Store>, ArchiveConfigError> {
            Ok(self.store.as_ref().map(|s| SharedMemStore(Arc::clone(s))))
        }
    }

    type DocMap = HashMap<(String, String), (Json, i64, i64)>;

    #[derive(Default)]
    struct InMemEs {
        docs: Mutex<DocMap>,
        ops: Mutex<Vec<String>>,
    }

    impl EsBackend for InMemEs {
        fn call(
            &self,
            request: EsRequest,
        ) -> impl Future<Output = Result<EsResponse, EsError>> + Send {
            self.ops
                .lock()
                .unwrap()
                .push(format!("{} {}", request.method.as_str(), request.path));
            let mut docs = self.docs.lock().unwrap();
            let path = request.path.as_str();
            if request.method == Method::Get && path.starts_with("/memory-session/_doc/") {
                let id = path.trim_start_matches("/memory-session/_doc/");
                return std::future::ready(Ok(
                    match docs.get(&("memory-session".to_owned(), id.to_owned())) {
                        Some((src, seq, term)) => EsResponse {
                            status: 200,
                            body: json!({
                                "found": true,
                                "_source": src,
                                "_seq_no": seq,
                                "_primary_term": term
                            }),
                        },
                        None => EsResponse {
                            status: 404,
                            body: json!({"found": false}),
                        },
                    },
                ));
            }
            if request.method == Method::Put && path.starts_with("/memory-session/_create/") {
                let id = path.trim_start_matches("/memory-session/_create/");
                let key = ("memory-session".to_owned(), id.to_owned());
                if docs.contains_key(&key) {
                    return std::future::ready(Ok(EsResponse {
                        status: 409,
                        body: json!({"error": "conflict"}),
                    }));
                }
                let EsBody::Json(body) = request.body else {
                    unreachable!();
                };
                docs.insert(key, (body, 1, 1));
                return std::future::ready(Ok(EsResponse {
                    status: 201,
                    body: json!({"result": "created"}),
                }));
            }
            if request.method == Method::Put && path.starts_with("/memory-session/_doc/") {
                let id = path.trim_start_matches("/memory-session/_doc/");
                let key = ("memory-session".to_owned(), id.to_owned());
                let want_seq: Option<i64> = request
                    .query
                    .iter()
                    .find(|(k, _)| k == "if_seq_no")
                    .and_then(|(_, v)| v.parse().ok());
                if let Some((_, cur_seq, _)) = docs.get(&key)
                    && want_seq.is_some_and(|w| w != *cur_seq)
                {
                    return std::future::ready(Ok(EsResponse {
                        status: 409,
                        body: json!({"error": "conflict"}),
                    }));
                }
                let next_seq = docs.get(&key).map(|(_, s, _)| s + 1).unwrap_or(1);
                let EsBody::Json(body) = request.body else {
                    unreachable!();
                };
                docs.insert(key, (body, next_seq, 1));
                return std::future::ready(Ok(EsResponse {
                    status: 200,
                    body: json!({"result": "updated"}),
                }));
            }
            if request.method == Method::Delete && path.starts_with("/memory-session/_doc/") {
                let id = path.trim_start_matches("/memory-session/_doc/");
                let key = ("memory-session".to_owned(), id.to_owned());
                let removed = docs.remove(&key).is_some();
                return std::future::ready(Ok(EsResponse {
                    status: if removed { 200 } else { 404 },
                    body: json!({}),
                }));
            }
            if request.method == Method::Post && path == "/_bulk" {
                let EsBody::NdJson(ref nd) = request.body else {
                    unreachable!();
                };
                let mut items = Vec::new();
                let mut lines = nd.lines();
                while let Some(action_line) = lines.next() {
                    let act: Json = serde_json::from_str(action_line).unwrap();
                    if let Some(idx) = act.get("index") {
                        let data_line = lines.next().unwrap();
                        let data: Json = serde_json::from_str(data_line).unwrap();
                        let index = idx["_index"].as_str().unwrap().to_owned();
                        let id = idx["_id"].as_str().unwrap().to_owned();
                        docs.insert((index, id), (data, 1, 1));
                        items.push(json!({"index": {"_seq_no": 1, "_primary_term": 1}}));
                    } else if let Some(del) = act.get("delete") {
                        let index = del["_index"].as_str().unwrap().to_owned();
                        let id = del["_id"].as_str().unwrap().to_owned();
                        docs.remove(&(index, id));
                        items.push(json!({"delete": {"status": 200}}));
                    } else if let Some(upd) = act.get("update") {
                        let _ = lines.next();
                        let index = upd["_index"].as_str().unwrap().to_owned();
                        let id = upd["_id"].as_str().unwrap().to_owned();
                        if docs.contains_key(&(index, id)) {
                            items.push(json!({"update": {"status": 200}}));
                        } else {
                            items.push(
                                json!({"update": {"status": 404, "error": {"type": "not_found"}}}),
                            );
                        }
                    }
                }
                return std::future::ready(Ok(EsResponse {
                    status: 200,
                    body: json!({"errors": false, "items": items}),
                }));
            }
            if request.method == Method::Post && path.ends_with("/_delete_by_query") {
                let to_remove: Vec<(String, String)> = docs
                    .keys()
                    .filter(|(idx, _)| idx == "memory-session-message")
                    .cloned()
                    .collect();
                let n = to_remove.len();
                for k in to_remove {
                    docs.remove(&k);
                }
                return std::future::ready(Ok(EsResponse {
                    status: 200,
                    body: json!({"deleted": n}),
                }));
            }
            if request.method == Method::Post && path.ends_with("/_update/") {
                return std::future::ready(Ok(EsResponse {
                    status: 200,
                    body: json!({}),
                }));
            }
            if request.method == Method::Post && path.contains("/_update/") {
                let id = path.split("/_update/").nth(1).unwrap();
                let key = ("memory-session".to_owned(), id.to_owned());
                if let Some((src, seq, _)) = docs.get_mut(&key) {
                    if let EsBody::Json(ref b) = request.body
                        && let Some(patch) = b.get("doc").and_then(Json::as_object)
                        && let Some(obj) = src.as_object_mut()
                    {
                        for (k, v) in patch {
                            obj.insert(k.clone(), v.clone());
                        }
                    }
                    *seq += 1;
                    return std::future::ready(Ok(EsResponse {
                        status: 200,
                        body: json!({"result": "updated"}),
                    }));
                }
                return std::future::ready(Ok(EsResponse {
                    status: 404,
                    body: json!({}),
                }));
            }
            if request.method == Method::Post && path.ends_with("/_count") {
                return std::future::ready(Ok(EsResponse {
                    status: 200,
                    body: json!({"count": docs.len()}),
                }));
            }
            std::future::ready(Ok(EsResponse {
                status: 404,
                body: json!({}),
            }))
        }
    }

    struct StubEmbedder;
    impl Embedder for StubEmbedder {
        fn dimensions(&self) -> usize {
            3
        }
        fn embed_batch(
            &self,
            inputs: &[String],
            _input_type: InputType,
        ) -> impl Future<Output = Result<Vec<Vec<f32>>, EmbedError>> + Send {
            std::future::ready(Ok(vec![vec![0.1, 0.2, 0.3]; inputs.len()]))
        }
    }

    fn make_service(
        shadow_readonly: bool,
        store: Option<Arc<MemObjectStore>>,
        es: Arc<InMemEs>,
        journal: Arc<NoopWriteJournal>,
    ) -> DefaultSessionsService<
        StubGate,
        StubParser,
        StubRedactor,
        StubArchiveNames,
        StubArchiveCodec,
        StubArchiveConfig,
        InMemEs,
        StubEmbedder,
        DefaultSessionSearch,
        NoopWriteJournal,
    > {
        let mut env = Env::new();
        if shadow_readonly {
            env.insert("SHADOW_READONLY".to_owned(), "1".to_owned());
        }
        let svc = DefaultSessionsService::new(
            Arc::new(StubGate {
                configured: true,
                secret: "sec",
                deny_authz: false,
                host: Some("h1".to_owned()),
            }),
            Arc::new(StubParser),
            Arc::new(StubRedactor {
                secret_needle: Some("SECRET_TOKEN"),
            }),
            Arc::new(StubArchiveNames),
            Arc::new(StubArchiveCodec),
            Arc::new(StubArchiveConfig {
                store,
                disabled: false,
            }),
            es,
            Arc::new(StubEmbedder),
            Arc::new(DefaultSessionSearch::default()),
            journal,
            env,
        );
        svc.set_ready_for_test(true);
        svc
    }

    #[test]
    fn strict_load_rejects_duplicates_constants_surrogates_and_depth_65() {
        let codec = DefaultSegmentCodec;
        assert_eq!(
            codec.strict_load(r#"{"a":1,"a":2}"#).unwrap_err(),
            BadLine("duplicate-key".to_owned())
        );
        assert_eq!(
            codec.strict_load(r#"{"a":NaN}"#).unwrap_err(),
            BadLine("non-finite-number".to_owned())
        );
        assert_eq!(
            codec.strict_load(r#"{"a":"\ud800"}"#).unwrap_err(),
            BadLine("surrogate".to_owned())
        );
        assert_eq!(
            codec.strict_load(r#"{"a":"\u+123"}"#).unwrap_err(),
            BadLine("invalid-json".to_owned())
        );
        assert_eq!(
            codec.strict_load("[1,2]").unwrap_err(),
            BadLine("not-an-object".to_owned())
        );

        let mut deep = String::from("{");
        for _ in 0..64 {
            deep.push_str(r#""a":{"#);
        }
        deep.push_str(r#""x":1"#);
        for _ in 0..65 {
            deep.push('}');
        }
        assert_eq!(
            codec.strict_load(&deep).unwrap_err(),
            BadLine("too-deep".to_owned())
        );

        let (_val, strings) = codec.strict_load(r#"{"k":"v","n":1}"#).unwrap();
        assert_eq!(strings, 3); // "k", "v", "n"
        let canon = codec
            .canonical_line(&json!({"t": "\u{2028}x\u{2029}"}))
            .unwrap();
        assert!(canon.contains("\\u2028") && canon.contains("\\u2029"));
    }

    #[test]
    fn index_definitions_match_es_indices_v2_json() {
        let session_file: Json = serde_json::from_str(include_str!(
            "../../../../es-indices-v2/memory-session.json"
        ))
        .unwrap();
        let message_file: Json = serde_json::from_str(include_str!(
            "../../../../es-indices-v2/memory-session-message.json"
        ))
        .unwrap();

        let (session_def, session_schema) = session_index_definition(None);
        let (message_def, message_schema) = message_index_definition(None);
        assert_eq!(session_schema, "session/1");
        assert_eq!(message_schema, "session-message/1");
        assert_eq!(session_def, session_file);
        assert_eq!(message_def, message_file);
    }

    #[test]
    fn gate_order_and_readiness_and_shadow_readonly() {
        let es = Arc::new(InMemEs::default());
        let svc = make_service(true, None, es, Arc::new(NoopWriteJournal));
        svc.set_ready_for_test(false);

        // Missing secret -> 401 even when raw_path is bad and not ready
        let r1 = block_on(svc.handle(SessionsRequest {
            method: "GET".to_owned(),
            raw_path: "/../status".to_owned(),
            query: vec![],
            headers: vec![],
            body: vec![],
        }));
        assert_eq!(r1.status, 401);

        // Encoded separator -> 403 forbidden
        let r2 = block_on(svc.handle(SessionsRequest {
            method: "GET".to_owned(),
            raw_path: "/archive%2ftool-results".to_owned(),
            query: vec![],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: vec![],
        }));
        assert_eq!(r2.status, 403);

        // Not ready -> /status is 200 (ready:false), others 503 index_unavailable
        let r_status = block_on(svc.handle(SessionsRequest {
            method: "GET".to_owned(),
            raw_path: "/status".to_owned(),
            query: vec![],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: vec![],
        }));
        assert_eq!(r_status.status, 200);
        let st_json: Json = serde_json::from_slice(&r_status.body).unwrap();
        assert_eq!(st_json["ready"], false);

        let r_search = block_on(svc.handle(SessionsRequest {
            method: "POST".to_owned(),
            raw_path: "/search".to_owned(),
            query: vec![],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: b"{}".to_vec(),
        }));
        assert_eq!(r_search.status, 503);

        // Ready + SHADOW_READONLY=1 -> all 5 write routes return 403 shadow_readonly
        svc.set_ready_for_test(true);
        for (method, path) in [
            ("POST", "/ingest"),
            ("POST", "/blob"),
            ("POST", "/state"),
            ("DELETE", "/session"),
            ("DELETE", "/purged"),
        ] {
            let r = block_on(svc.handle(SessionsRequest {
                method: method.to_owned(),
                raw_path: path.to_owned(),
                query: vec![],
                headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
                body: b"{}".to_vec(),
            }));
            assert_eq!(r.status, 403, "{method} {path}");
            let body: Json = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(body["error"], "shadow_readonly");
        }
    }

    #[test]
    fn ingest_archive_blob_purge_and_clear_purged_roundtrip() {
        let es = Arc::new(InMemEs::default());
        let obj_store = Arc::new(MemObjectStore::default());
        let svc = make_service(
            false,
            Some(Arc::clone(&obj_store)),
            Arc::clone(&es),
            Arc::new(NoopWriteJournal),
        );

        let line = r#"{"message":{"content":"hello"},"type":"user","uuid":"u-1"}"#;
        let seg_sha = sha256_hex(format!("{line}\n").as_bytes());
        let req_body = json!({
            "client": {"host": "h1", "redact_version": "r1"},
            "file": {
                "session_id": "sid-1",
                "project_dir": "proj-1",
                "jsonl_path": "/tmp/sid-1.jsonl",
                "kind": "main"
            },
            "segment": {
                "generation": 0,
                "offset": 0,
                "end_offset": 1,
                "sha256": seg_sha,
                "lines": [line]
            }
        });

        // Gzipped body
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&serde_json::to_vec(&req_body).unwrap())
            .unwrap();
        let gz_bytes = gz.finish().unwrap();

        let ingest_resp = block_on(svc.handle(SessionsRequest {
            method: "POST".to_owned(),
            raw_path: "/ingest".to_owned(),
            query: vec![],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: gz_bytes,
        }));
        assert_eq!(ingest_resp.status, 200);
        let ing: Json = serde_json::from_slice(&ingest_resp.body).unwrap();
        let sk = ing["session_key"].as_str().unwrap().to_owned();
        assert_eq!(ing["indexed"], 1);
        assert_eq!(ing["archive"], "written");

        // GET /archive
        let arch_resp = block_on(svc.handle(SessionsRequest {
            method: "GET".to_owned(),
            raw_path: "/archive".to_owned(),
            query: vec![("session_key".to_owned(), sk.clone())],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: vec![],
        }));
        assert_eq!(arch_resp.status, 200);
        assert_eq!(
            String::from_utf8_lossy(&arch_resp.body),
            format!("{line}\n")
        );

        // POST /blob + GET /archive/tool-results
        let blob_content = "tool output";
        let blob_resp = block_on(
            svc.handle(SessionsRequest {
                method: "POST".to_owned(),
                raw_path: "/blob".to_owned(),
                query: vec![],
                headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
                body: serde_json::to_vec(&json!({
                    "session_key": sk,
                    "name": "tr-1.txt",
                    "sha256": sha256_hex(blob_content.as_bytes()),
                    "content": blob_content,
                }))
                .unwrap(),
            }),
        );
        assert_eq!(blob_resp.status, 200);

        let tr_resp = block_on(svc.handle(SessionsRequest {
            method: "GET".to_owned(),
            raw_path: "/archive/tool-results".to_owned(),
            query: vec![("session_key".to_owned(), sk.clone())],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: vec![],
        }));
        assert_eq!(tr_resp.status, 200);
        let mut archive_tar = tar::Archive::new(tr_resp.body.as_slice());
        let mut entries = archive_tar.entries().unwrap();
        let mut first = entries.next().unwrap().unwrap();
        assert_eq!(first.path().unwrap().to_str().unwrap(), "tr-1.txt");
        let mut got_blob = String::new();
        first.read_to_string(&mut got_blob).unwrap();
        assert_eq!(got_blob, blob_content);

        // DELETE /session -> purged tombstone, objects & messages deleted
        let del_resp = block_on(svc.handle(SessionsRequest {
            method: "DELETE".to_owned(),
            raw_path: "/session".to_owned(),
            query: vec![("session_key".to_owned(), sk.clone())],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: vec![],
        }));
        assert_eq!(del_resp.status, 200);
        let del_json: Json = serde_json::from_slice(&del_resp.body).unwrap();
        assert_eq!(del_json["deleted_objects"], 2);
        assert_eq!(del_json["deleted_docs"], 1);
        assert!(obj_store.objects.lock().unwrap().is_empty());

        // Subsequent POST /state -> 409 purged
        let state_resp = block_on(svc.handle(SessionsRequest {
            method: "POST".to_owned(),
            raw_path: "/state".to_owned(),
            query: vec![],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: serde_json::to_vec(&json!({"session_key": sk, "jsonl_exists": false})).unwrap(),
        }));
        assert_eq!(state_resp.status, 409);

        // DELETE /purged -> cleared: true
        let clear_resp = block_on(svc.handle(SessionsRequest {
            method: "DELETE".to_owned(),
            raw_path: "/purged".to_owned(),
            query: vec![("session_key".to_owned(), sk.clone())],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: vec![],
        }));
        assert_eq!(clear_resp.status, 200);
    }

    #[test]
    fn write_journal_failure_aborts_forward_write_with_503() {
        let es = Arc::new(InMemEs::default());
        let bad_journal_path: PathBuf = std::env::temp_dir(); // directory -> open() fails
        let journal = Arc::new(FileWriteJournal::new(
            &bad_journal_path,
            JournalProc::Server,
        ));
        let mut env = Env::new();
        env.insert("SESSION_ARCHIVE_BACKEND".to_owned(), "none".to_owned());

        let svc = DefaultSessionsService::new(
            Arc::new(StubGate {
                configured: true,
                secret: "sec",
                deny_authz: false,
                host: Some("h1".to_owned()),
            }),
            Arc::new(StubParser),
            Arc::new(StubRedactor {
                secret_needle: None,
            }),
            Arc::new(StubArchiveNames),
            Arc::new(StubArchiveCodec),
            Arc::new(StubArchiveConfig {
                store: None,
                disabled: true,
            }),
            Arc::clone(&es),
            Arc::new(StubEmbedder),
            Arc::new(DefaultSessionSearch::default()),
            journal,
            env,
        );
        svc.set_ready_for_test(true);

        let line = r#"{"type":"user"}"#;
        let req_body = json!({
            "client": {"host": "h1", "redact_version": "r1"},
            "file": {"session_id": "s1", "project_dir": "p1", "jsonl_path": "/a", "kind": "main"},
            "segment": {
                "generation": 0,
                "offset": 0,
                "end_offset": 1,
                "sha256": sha256_hex(format!("{line}\n").as_bytes()),
                "lines": [line]
            }
        });
        let resp = block_on(svc.handle(SessionsRequest {
            method: "POST".to_owned(),
            raw_path: "/ingest".to_owned(),
            query: vec![],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: serde_json::to_vec(&req_body).unwrap(),
        }));
        assert_eq!(resp.status, 503);
        assert!(es.docs.lock().unwrap().is_empty());
    }

    #[test]
    fn canonical_line_and_archive_preserve_non_alphabetical_key_order() {
        let codec = DefaultSegmentCodec;
        let line = r#"{"type":"user","uuid":"u-1","message":{"content":"hello"}}"#;
        let (parsed, _) = codec.strict_load(line).unwrap();
        assert_eq!(codec.canonical_line(&parsed).unwrap(), line);

        let es = Arc::new(InMemEs::default());
        let obj_store = Arc::new(MemObjectStore::default());
        let svc = make_service(
            false,
            Some(Arc::clone(&obj_store)),
            Arc::clone(&es),
            Arc::new(NoopWriteJournal),
        );
        let req_body = json!({
            "client": {"host": "h1", "redact_version": "r1"},
            "file": {
                "session_id": "sid-order",
                "project_dir": "proj-order",
                "jsonl_path": "/tmp/sid-order.jsonl",
                "kind": "main"
            },
            "segment": {
                "generation": 0,
                "offset": 0,
                "end_offset": 1,
                "sha256": sha256_hex(format!("{line}\n").as_bytes()),
                "lines": [line]
            }
        });
        let ingest_resp = block_on(svc.handle(SessionsRequest {
            method: "POST".to_owned(),
            raw_path: "/ingest".to_owned(),
            query: vec![],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: serde_json::to_vec(&req_body).unwrap(),
        }));
        assert_eq!(ingest_resp.status, 200);
        let ing: Json = serde_json::from_slice(&ingest_resp.body).unwrap();
        let sk = ing["session_key"].as_str().unwrap().to_owned();

        let arch_resp = block_on(svc.handle(SessionsRequest {
            method: "GET".to_owned(),
            raw_path: "/archive".to_owned(),
            query: vec![("session_key".to_owned(), sk)],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: vec![],
        }));
        assert_eq!(arch_resp.status, 200);
        assert_eq!(
            String::from_utf8_lossy(&arch_resp.body),
            format!("{line}\n")
        );
    }

    #[test]
    fn dropped_slot_waiter_restores_waiters_and_by_caller() {
        let slots = Arc::new(SegmentSlots::new(1, 2, 1, Duration::from_secs(5)));
        block_on(async {
            let held = slots.acquire("c1").await.unwrap();
            let waiting = slots.acquire("c2");
            let timed_out = tokio::time::timeout(Duration::from_millis(10), waiting).await;
            assert!(timed_out.is_err());

            {
                let s = slots.state.lock().unwrap();
                assert_eq!(s.waiters, 0);
                assert!(!s.by_caller.contains_key("c2"));
                assert_eq!(s.active, 1);
            }
            drop(held);
            let s = slots.state.lock().unwrap();
            assert_eq!(s.active, 0);
            assert!(s.by_caller.is_empty());
        });
    }

    #[test]
    fn redactor_error_on_jsonl_path_fails_closed() {
        struct FailingTextRedactor;
        impl Redactor for FailingTextRedactor {
            fn ruleset_version(&self) -> &'static str {
                "r1"
            }
            fn supports(&self, version: &str) -> bool {
                version == "r1"
            }
            fn load_key(&self, _path: &str) -> Result<HmacKey, RedactError> {
                Ok(HmacKey(vec![1]))
            }
            fn redact_text(
                &self,
                text: &str,
                _key: &HmacKey,
                _version: &str,
            ) -> Result<(String, KindCounts), RedactError> {
                Ok((text.to_owned(), BTreeMap::new()))
            }
            fn redact_record(
                &self,
                record: &Json,
                _key: &HmacKey,
                _version: &str,
            ) -> Result<(Json, KindCounts), RedactError> {
                Ok((record.clone(), BTreeMap::new()))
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
                Err(RedactError::Aborted)
            }
        }

        let es = Arc::new(InMemEs::default());
        let mut env = Env::new();
        env.insert("SESSION_ARCHIVE_BACKEND".to_owned(), "none".to_owned());
        let svc = DefaultSessionsService::new(
            Arc::new(StubGate {
                configured: true,
                secret: "sec",
                deny_authz: false,
                host: Some("h1".to_owned()),
            }),
            Arc::new(StubParser),
            Arc::new(FailingTextRedactor),
            Arc::new(StubArchiveNames),
            Arc::new(StubArchiveCodec),
            Arc::new(StubArchiveConfig {
                store: None,
                disabled: true,
            }),
            Arc::clone(&es),
            Arc::new(StubEmbedder),
            Arc::new(DefaultSessionSearch::default()),
            Arc::new(NoopWriteJournal),
            env,
        );
        svc.set_ready_for_test(true);

        let line = r#"{"type":"user"}"#;
        let req_body = json!({
            "client": {"host": "h1", "redact_version": "r1"},
            "file": {"session_id": "s1", "project_dir": "p1", "jsonl_path": "/a", "kind": "main"},
            "segment": {
                "generation": 0,
                "offset": 0,
                "end_offset": 1,
                "sha256": sha256_hex(format!("{line}\n").as_bytes()),
                "lines": [line]
            }
        });
        let resp = block_on(svc.handle(SessionsRequest {
            method: "POST".to_owned(),
            raw_path: "/ingest".to_owned(),
            query: vec![],
            headers: vec![("x-proxy-secret".to_owned(), "sec".to_owned())],
            body: serde_json::to_vec(&req_body).unwrap(),
        }));
        assert_eq!(resp.status, 413);
        assert!(es.docs.lock().unwrap().is_empty());
    }
}
