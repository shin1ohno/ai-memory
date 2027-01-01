//! The frozen internal seam of the `sessions` and `session-maint` crates (plan 4.6, streams
//! B1 to B4).
//!
//! Every item here is a trait or a plain data type; there is no implementation. Each stream
//! writes its own files against these declarations, and the other streams compile against
//! stubs of them, so the four streams do not wait for each other. The spec that lists each
//! method with its Python source (`file:line`), error type, owner and consumers is
//! `contracts/sessions-seam.md`; keep the two in step.
//!
//! Ownership (plan 4.6 file table):
//!
//! | Stream | Implements | Python |
//! |---|---|---|
//! | B1 | [`Redactor`], [`CodexNormalizer`], [`Parser`] | `session_redact.py`, `session_codex.py`, `sessions_parse.py` |
//! | B2 | [`SigV4`], [`ArchiveNames`], [`ArchiveCodec`], [`ObjectStore`], [`ArchiveConfig`] | `sessions_sigv4.py`, `sessions_archive.py` |
//! | B3 | [`SegmentCodec`], [`SessionStore`], [`SessionSearch`], [`SessionsService`] | `sessions_app.py`, `sessions_search.py` |
//! | B4 | [`Maintenance`] | `sessions_maint.py` |
//! | A1 | [`SessionsGate`] (in memory-core's identity) | `identity.py` |
//! | unassigned | [`WriteJournal`] (Rust only; see the spec's open questions) | none |
//!
//! Conventions, following `memory_core`:
//!
//! * async methods are written `-> impl Future<Output = ...> + Send`, so a trait carries no
//!   runtime crate and is not object safe. Where Python picks an implementation at run time
//!   (S3 or GCS), the trait exposes an associated type instead of a `dyn`.
//! * documents that are Elasticsearch `_source` bodies stay [`Json`]: their shape is frozen
//!   by C-ES-1 (`es-indices-v2/*.json`), not by Rust types.
//! * a method that Python can fail with an exception returns `Result`; the error enum names
//!   the Python exception classes it stands for.
//! * nothing here reads the environment or the clock except through an argument, so a stub
//!   is a plain struct.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::time::Instant;

use memory_core::{Embedder, EsBackend};

/// A JSON value: a parsed transcript record, an ES `_source`, or a response body.
pub type Json = serde_json::Value;

/// A process environment as an explicit argument (`SESSION_ARCHIVE_*`, `SESSION_MAINT_*`).
pub type Env = BTreeMap<String, String>;

/// Per-kind counts of masked secrets (`dict[str, int]` in `session_redact.py`).
pub type KindCounts = BTreeMap<String, u64>;

// ---------------------------------------------------------------------------------------
// Shared types
// ---------------------------------------------------------------------------------------

/// Which agent wrote a transcript (`source` in the ingest request, C-SES-6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Claude Code JSONL; the default.
    Claude,
    /// Codex rollout; `project_dir` starts with `codex-`.
    Codex,
    /// Antigravity projection (`agy-text/1`); has no archive.
    Agy,
}

/// An HTTP-visible failure: `{"error": code, ...extra}` with `status`.
///
/// Stands for `HTTPError` (`sessions_app.py:126`) and `_LocalHTTPError`
/// (`sessions_search.py:93`). `extra` holds the additional keys (`lines`, `kinds`,
/// `expected_offset`, `generation`, `reason`), already a JSON object or `Null`.
#[derive(Clone, Debug, PartialEq)]
pub struct HttpError {
    pub status: u16,
    pub code: String,
    pub extra: Json,
}

impl HttpError {
    pub fn new(status: u16, code: &str) -> Self {
        HttpError {
            status,
            code: code.to_owned(),
            extra: Json::Null,
        }
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.status, self.code)
    }
}

impl std::error::Error for HttpError {}

/// The caller the gate authorised: the verified identity plus the host and scope the
/// policy granted (`sessions_app.py:1584`, `{**ident, "host": host, "scope": scope}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub sub: String,
    pub client_id: String,
    /// `authorization_code` or `client_credentials`.
    pub grant: String,
    /// `client_id` for client_credentials, `sub` for authorization_code.
    pub agent: String,
    /// `None` for a host-less identity (may purge any host, cannot ingest; C-SES-7).
    pub host: Option<String>,
    /// `sessions:ingest`, `sessions:read` or `sessions:purge`.
    pub scope: String,
}

// ---------------------------------------------------------------------------------------
// B1: redaction (session_redact.py, C-SES-4)
// ---------------------------------------------------------------------------------------

/// `MAX_VALUE_CHARS` (`session_redact.py:73`): a longer string becomes `[REDACTED:oversize]`.
pub const REDACT_MAX_VALUE_CHARS: usize = 1_000_000;
/// `MAX_RECORD_CHARS` (`session_redact.py:74`).
pub const REDACT_MAX_RECORD_CHARS: usize = 4_000_000;

/// The HMAC key that tags masked values (`load_key`, `session_redact.py:52`).
#[derive(Clone, PartialEq, Eq)]
pub struct HmacKey(pub Vec<u8>);

impl fmt::Debug for HmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacKey(..)")
    }
}

/// A budget callback was told to stop, mid-record (`_check` raising in Python).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aborted;

/// Redaction failures. Messages never carry a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedactError {
    /// `KeyMissing` (`session_redact.py:47`): key file absent, unreadable or empty. Callers
    /// fail closed.
    KeyMissing(String),
    /// `_check_version` (`:160`): the ruleset is not in `SUPPORTED_VERSIONS`.
    UnsupportedVersion(String),
    /// The `check` callback of [`Redactor::detect_record`] returned [`Aborted`].
    Aborted,
}

impl fmt::Display for RedactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RedactError::KeyMissing(m) => write!(f, "{m}"),
            RedactError::UnsupportedVersion(v) => write!(f, "unsupported redact version {v}"),
            RedactError::Aborted => f.write_str("redaction aborted"),
        }
    }
}

impl std::error::Error for RedactError {}

/// Session secret masking, rulesets `r1` and `r2`. Must reproduce every vector of
/// `memory-mcp/conformance/session_redact_<ruleset>.jsonl` byte for byte (C-SES-4).
///
/// Owner: B1. Consumers: B3 (ingest scan, `/blob`, `jsonl_path` check), B4 (remask).
pub trait Redactor: Send + Sync {
    /// `RULESET_VERSION` (`session_redact.py:41`), `"r2"`.
    fn ruleset_version(&self) -> &'static str;

    /// Membership in `SUPPORTED_VERSIONS` (`:44`; used at `sessions_app.py:1011`).
    fn supports(&self, version: &str) -> bool;

    /// `load_key` (`:52`): read the key file, surrounding whitespace trimmed.
    fn load_key(&self, path: &str) -> Result<HmacKey, RedactError>;

    /// `redact_text` (`:256`): mask one string to a fixed point.
    fn redact_text(
        &self,
        text: &str,
        key: &HmacKey,
        version: &str,
    ) -> Result<(String, KindCounts), RedactError>;

    /// `redact_record` (`:350`): mask every string value and dict key of a parsed record.
    fn redact_record(
        &self,
        record: &Json,
        key: &HmacKey,
        version: &str,
    ) -> Result<(Json, KindCounts), RedactError>;

    /// `detect_record` (`:362`): sorted kinds of secrets still present, `oversize` included.
    /// `check` runs before each string is scanned; an `Err(Aborted)` stops the scan and
    /// surfaces as [`RedactError::Aborted`] (the server's CPU budget, C-SES-3).
    fn detect_record(
        &self,
        record: &Json,
        version: &str,
        check: Option<&mut dyn FnMut() -> Result<(), Aborted>>,
    ) -> Result<Vec<String>, RedactError>;

    /// `detect_text` (`:375`): `detect_record` for one bare string with a caller-chosen cap.
    fn detect_text(
        &self,
        text: &str,
        version: &str,
        max_chars: usize,
    ) -> Result<Vec<String>, RedactError>;
}

// ---------------------------------------------------------------------------------------
// B1: Codex rollouts (session_codex.py)
// ---------------------------------------------------------------------------------------

/// The per-session filter that drops inherited context from a Codex fork, with state that
/// survives between ingest segments (`IndexState`, `session_codex.py:30`).
pub trait CodexIndex: Send {
    /// `accept` (`:43`): true when the record belongs to this session's own history.
    fn accept(&mut self, rec: &Json) -> bool;

    /// `state` attribute (`:41`): the value to hand back as `saved` for the next segment.
    fn state(&self) -> Json;
}

/// Codex rollout normalisation into the common transcript shape.
///
/// Owner: B1. Consumer: B1's own [`Parser`] implementation only; the trait exists so the
/// parser can be tested against a stub, and so B3 can name `INTERACTIVE` through
/// [`CodexNormalizer::interactive_entrypoints`] (`sessions_parse.py:51`).
pub trait CodexNormalizer: Send + Sync {
    type Index: CodexIndex;

    /// `INTERACTIVE` (`session_codex.py:13`).
    fn interactive_entrypoints(&self) -> &'static [&'static str];

    /// `is_codex` (`:16`): the entrypoint starts with `codex-`.
    fn is_codex(&self, entrypoint: Option<&str>) -> bool;

    /// `text_content` (`:20`): the text of a Codex content value (string or block list).
    fn text_content(&self, content: &Json) -> String;

    /// `IndexState(session_id, saved)` (`:30-41`).
    fn new_index(&self, session_id: &str, saved: Option<&Json>) -> Self::Index;

    /// `normalize` (`:73`): the common record for one Codex record; `position` is the
    /// record's line offset.
    fn normalize(
        &self,
        rec: &Json,
        position: u64,
        entrypoint: Option<&str>,
        cwd: Option<&str>,
    ) -> Json;
}

// ---------------------------------------------------------------------------------------
// B1: segment parsing (sessions_parse.py, C-SES-6)
// ---------------------------------------------------------------------------------------

/// The line indexes of records that fail agy validation (`AgyValidationError`,
/// `sessions_parse.py:63`); the server answers 422 `invalid_agy_record` with them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgyValidationError {
    pub lines: Vec<usize>,
}

impl fmt::Display for AgyValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid agy projection")
    }
}

impl std::error::Error for AgyValidationError {}

/// What one segment adds to its session doc (`_new_delta`, `sessions_parse.py:248`, plus
/// `entrypoint_effective` set at `:410`). The server folds it with [`Parser::merge_session`]
/// and reads `updated_at` itself (`sessions_app.py:1203`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SessionDelta {
    pub first_cwd: Option<String>,
    pub cwd_candidates: Vec<String>,
    pub git_branch: Option<String>,
    pub entrypoint: Option<String>,
    pub entrypoint_effective: Option<String>,
    pub cc_version: Option<String>,
    pub started_at: Option<String>,
    pub updated_at: Option<String>,
    /// Title source (`custom-title`, `ai-title`, `summary`, `first-user`) to text.
    pub titles: BTreeMap<String, String>,
    pub message_count: u64,
    pub text_message_count: u64,
    pub tombstones: u64,
}

/// Skipped and unknown record counts (`new_counters`, `sessions_parse.py:243`); the server
/// adds them into its `/status` counters (`sessions_app.py:1132-1133`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParseCounters {
    pub unknown_types: BTreeMap<String, u64>,
    pub skipped_noise: u64,
    pub skipped_meta: u64,
    pub invalid_lines: u64,
    pub missing_uuid: u64,
    pub tombstones: u64,
}

/// Arguments of [`Parser::parse_lines`] (`sessions_parse.py:288`). `lines` are the masked,
/// canonical JSON lines of one segment, in file order.
#[derive(Clone, Debug)]
pub struct ParseRequest<'a> {
    pub session_key: &'a str,
    /// `main` or `subagent`.
    pub kind: &'a str,
    pub lines: &'a [String],
    pub start_offset: u64,
    pub host: &'a str,
    pub session_id: &'a str,
    pub agent_id: Option<&'a str>,
    /// The session's entrypoint from earlier segments.
    pub known_entrypoint: Option<&'a str>,
    pub redact_version: &'a str,
    /// A Codex session's cwd from earlier segments.
    pub known_cwd: Option<&'a str>,
    pub source: Source,
    /// The `codex_state` of the previous segment's [`ParseOutput`].
    pub codex_state: Option<&'a Json>,
}

/// Result of parsing one segment (`{"docs", "delta", "counters", "codex_state"}`).
#[derive(Clone, Debug, PartialEq)]
pub struct ParseOutput {
    /// `memory-session-message` documents, each with `_id` (see [`Parser::doc_id`]).
    pub docs: Vec<Json>,
    pub delta: SessionDelta,
    pub counters: ParseCounters,
    /// Present for a Codex stream; the server stores it for the next segment.
    pub codex_state: Option<Json>,
}

/// Transcript parsing and session-doc folding.
///
/// Owner: B1. Consumers: B3 (ingest, preview), B4 (none directly; remask works on raw
/// archive lines).
pub trait Parser: Send + Sync {
    /// `PARSER_VERSION` (`sessions_parse.py:23`), `"p3"`; reported by `/status`.
    fn parser_version(&self) -> &'static str;

    /// `AGY_FORMAT` (`:24`), `"agy-text/1"`.
    fn agy_format(&self) -> &'static str;

    /// `AGY_UUID_RE.fullmatch` (`:25`; used at `sessions_app.py:1024`): lower-case UUID.
    fn is_agy_uuid(&self, value: &str) -> bool;

    /// `is_agy_session` (`:57`): the doc or request names the agy namespace.
    fn is_agy_session(&self, src: &Json) -> bool;

    /// `validate_source_records` (`:83`): a non-agy segment must not contain agy records.
    fn validate_source_records(
        &self,
        lines: &[String],
        source: Source,
    ) -> Result<(), AgyValidationError>;

    /// `validate_agy_segment` (`:98`): the whole projection is validated before either sink
    /// sees it. Returns the last step index seen; `last_step_idx` is -1 for a new session.
    fn validate_agy_segment(
        &self,
        lines: &[String],
        session_id: &str,
        offset: u64,
        cwd_candidates: Option<&[String]>,
        last_step_idx: i64,
    ) -> Result<i64, AgyValidationError>;

    /// `parse_lines` (`:288`, agy path `_parse_agy_lines` `:254`).
    fn parse_lines(&self, req: &ParseRequest<'_>) -> ParseOutput;

    /// `merge_session` (`:430`): fold a delta into the session doc fields (pure).
    fn merge_session(
        &self,
        existing: Option<&Json>,
        delta: &SessionDelta,
        project_dir: &str,
    ) -> Json;

    /// `choose_resume_cwd` (`:415`): the candidate whose encoding names `project_dir`, and
    /// whether that was verified.
    fn choose_resume_cwd(
        &self,
        cwd_candidates: &[String],
        project_dir: &str,
    ) -> (Option<String>, bool);

    /// `encode_cwd` (`:145`).
    fn encode_cwd(&self, cwd: &str) -> String;

    /// `doc_id` (`:150`): `sha1("<session_key>:<uuid>")` in lower-case hex.
    fn doc_id(&self, session_key: &str, uuid: &str) -> String;

    /// `_cap_bytes` (`:166`; used at `sessions_app.py:942`): UTF-8 prefix of at most `n`
    /// bytes, cut on a character boundary.
    fn cap_bytes(&self, s: &str, n: usize) -> String;
}

// ---------------------------------------------------------------------------------------
// B2: SigV4 (sessions_sigv4.py)
// ---------------------------------------------------------------------------------------

/// Arguments of [`SigV4::sign_headers`] (`sessions_sigv4.py:81`).
#[derive(Clone, Debug)]
pub struct SignParams<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    /// The canonical query string from [`SigV4::canonical_query`].
    pub query: &'a str,
    pub payload: &'a [u8],
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub region: &'a str,
    /// `s3` for the archive.
    pub service: &'a str,
    /// `%Y%m%dT%H%M%SZ`; passed in so a signature is reproducible.
    pub amz_date: &'a str,
    pub extra_headers: &'a [(String, String)],
}

/// AWS Signature Version 4, header-signed over `host;x-amz-content-sha256;x-amz-date`
/// (C-SES-8). The intermediate steps (`canonical_request`, `string_to_sign`, `signing_key`,
/// `authorization`) are B2-internal and tested against the AWS vectors, not part of the seam.
///
/// Owner: B2. Consumer: B2's own S3 backend; B3 and B4 do not call it.
pub trait SigV4: Send + Sync {
    /// `sha256_hex` (`:27`).
    fn sha256_hex(&self, data: &[u8]) -> String;

    /// `canonical_query` (`:31`): sorted, percent-encoded `k=v&...`.
    fn canonical_query(&self, params: &[(String, String)]) -> String;

    /// `sign_headers` (`:81`): lower-cased header names to values, `authorization` included.
    fn sign_headers(&self, p: &SignParams<'_>) -> BTreeMap<String, String>;
}

// ---------------------------------------------------------------------------------------
// B2: archive (sessions_archive.py, C-SES-8)
// ---------------------------------------------------------------------------------------

/// `ZSTD_LEVEL` (`sessions_archive.py:49`).
pub const ARCHIVE_ZSTD_LEVEL: i32 = 3;
/// `MAX_CHUNK_OUTPUT` (`sessions_archive.py:52`): the decompression cap, 5 MiB.
pub const ARCHIVE_MAX_CHUNK_OUTPUT: usize = 5 * 1024 * 1024;

/// Archive failures, mapped by the server as follows (`sessions_app.py:1384-1392`):
/// `NotFound` is 409 `archive_incomplete`, `Unavailable` is 503 `archive_unavailable`,
/// `Corrupt` is 409 `archive_tampered`, `InvalidName` is 400 `invalid_name`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveError {
    /// `ArchiveUnavailable` (`sessions_archive.py:59`): not configured, store answered 5xx
    /// or a 4xx other than 404, or could not be reached.
    Unavailable(String),
    /// `ArchiveNotFound` (`:64`): the store answered 404.
    NotFound,
    /// `InvalidName` (`:68`).
    InvalidName(String),
    /// A bare `ArchiveError` from `decompress` (`:127`): not valid zstd, or the frame
    /// expands past the cap.
    Corrupt(String),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArchiveError::Unavailable(m) => write!(f, "archive unavailable: {m}"),
            ArchiveError::NotFound => f.write_str("archive object not found"),
            ArchiveError::InvalidName(m) => write!(f, "invalid archive name: {m}"),
            ArchiveError::Corrupt(m) => write!(f, "archive object corrupt: {m}"),
        }
    }
}

impl std::error::Error for ArchiveError {}

/// What an archive object name addresses (`object_name`, `sessions_archive.py:75`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    /// `sessions/<host>/<session_key>/`
    Prefix,
    /// `sessions/<host>/<session_key>/g<generation>/<offset:012d>.jsonl.zst`
    Segment { generation: u64, offset: u64 },
    /// `sessions/<host>/<session_key>/tool-results/<name>.zst`
    ToolResult { name: String },
}

/// Object names and the identifier shapes they are built from.
///
/// Owner: B2. Consumers: B3 (ingest, blob, archive reads, purge), B4 (expire, sweep, remask).
pub trait ArchiveNames: Send + Sync {
    /// `object_name` (`:75`): the single builder of archive object names.
    fn object_name(
        &self,
        host: &str,
        session_key: &str,
        kind: &ObjectKind,
    ) -> Result<String, ArchiveError>;

    /// `HOST_RE` (`:43`).
    fn is_valid_host(&self, host: &str) -> bool;

    /// `SESSION_ID_RE` (`:44`).
    fn is_valid_session_id(&self, session_id: &str) -> bool;

    /// `TOOL_RESULT_NAME_RE` (`:45`).
    fn is_valid_tool_result_name(&self, name: &str) -> bool;

    /// `SESSION_KEY_RE` (`:46`).
    fn is_valid_session_key(&self, session_key: &str) -> bool;
}

/// zstd framing of archive objects: level 3, content size in the frame header.
///
/// Owner: B2. Consumers: B3, B4.
pub trait ArchiveCodec: Send + Sync {
    /// `compress` (`:123`).
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, ArchiveError>;

    /// `decompress` (`:127`): bounded; any valid zstd frame is accepted. Over `max_output`
    /// is [`ArchiveError::Corrupt`].
    fn decompress(&self, data: &[u8], max_output: usize) -> Result<Vec<u8>, ArchiveError>;
}

/// One S3 or GCS bucket (`GCSBackend` `:162`, `S3Backend` `:231`, `MemoryBackend` `:325`).
///
/// Owner: B2. Consumers: B3 (through [`SessionStore::archive`]), B4 (the same).
pub trait ObjectStore: Send + Sync {
    /// `put` (`:198`, `:261`).
    fn put(&self, name: &str, data: &[u8])
    -> impl Future<Output = Result<(), ArchiveError>> + Send;

    /// `get` (`:204`, `:264`): [`ArchiveError::NotFound`] on 404.
    fn get(&self, name: &str) -> impl Future<Output = Result<Vec<u8>, ArchiveError>> + Send;

    /// `delete` (`:209`, `:269`): a missing object is success.
    fn delete(&self, name: &str) -> impl Future<Output = Result<(), ArchiveError>> + Send;

    /// `list` (`:214`, `:274`): every name under `prefix`, following continuation tokens.
    fn list(&self, prefix: &str) -> impl Future<Output = Result<Vec<String>, ArchiveError>> + Send;
}

/// A bad `SESSION_ARCHIVE_*` configuration (`ValueError` from `backend_from_env`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveConfigError(pub String);

impl fmt::Display for ArchiveConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "archive misconfigured: {}", self.0)
    }
}

impl std::error::Error for ArchiveConfigError {}

/// Backend selection from the environment.
///
/// Owner: B2. Consumers: B3, B4.
pub trait ArchiveConfig: Send + Sync {
    /// The backend type: an enum over S3 and GCS in the real implementation, a map in tests.
    type Store: ObjectStore;

    /// `archive_disabled` (`:292`): true only for `SESSION_ARCHIVE_BACKEND=none`; unset is
    /// not disabled (main segments are then 503 `archive_unavailable`).
    fn disabled(&self, env: &Env) -> bool;

    /// `backend_from_env` (`:300`): `Ok(None)` when unset or `none`; a set but invalid
    /// configuration is an error so a typo cannot disable the archive.
    fn backend_from_env(&self, env: &Env) -> Result<Option<Self::Store>, ArchiveConfigError>;
}

// ---------------------------------------------------------------------------------------
// B3: segment codec (sessions_app.py: strict_load, canonical_line, _scan_segment)
// ---------------------------------------------------------------------------------------

/// Why a line cannot be used (`_BadLine.kind`, `sessions_app.py:684`): `invalid-json`,
/// `not-an-object`, `too-deep`, `surrogate`, plus the duplicate-key and constant kinds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadLine(pub String);

/// A segment exceeds a CPU or size budget (`_OverBudget`, `sessions_app.py:678`); the code
/// is the 413 error: `too_many_lines`, `too_many_values` or `too_expensive`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverBudget(pub &'static str);

/// Which error a failed scan reports (`"error"` in the `_scan_segment` result).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanFailure {
    InvalidLine,
    UnmaskedSecret,
}

/// Result of [`SegmentCodec::scan_segment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOutcome {
    /// Indexes of lines that failed (empty means the segment is accepted).
    pub bad_lines: Vec<usize>,
    /// Sorted kinds: secret kinds, or [`BadLine`] kinds.
    pub kinds: Vec<String>,
    /// The canonical form of every accepted line (without the trailing newline).
    pub canonical: Vec<String>,
    /// `UnmaskedSecret` when the detector found one, else `InvalidLine`.
    pub failure: ScanFailure,
}

/// Strict JSONL handling shared by ingest and remask.
///
/// Owner: B3. Consumer: B4 (`canonical_line` in remask, `sessions_maint.py:305`).
pub trait SegmentCodec: Send + Sync {
    /// `strict_load` (`sessions_app.py:703`): duplicate keys, non-finite constants, lone
    /// surrogates and depth over 64 are bad lines. Returns the record and its string count
    /// (keys and values).
    fn strict_load(&self, line: &str) -> Result<(Json, usize), BadLine>;

    /// `canonical_line` (`:736`): compact JSON, UTF-8, U+2028 and U+2029 escaped.
    fn canonical_line(&self, rec: &Json) -> Result<String, BadLine>;

    /// `_scan_segment` (`:747`): strict load, detect-only re-scan with the client's declared
    /// ruleset, canonicalise. `deadline` is the 2 s CPU budget of C-SES-3.
    fn scan_segment<R: Redactor>(
        &self,
        redactor: &R,
        lines: &[String],
        version: &str,
        deadline: Option<Instant>,
    ) -> Result<ScanOutcome, OverBudget>;
}

// ---------------------------------------------------------------------------------------
// B3: the session store (sessions_app.py ES helpers; consumed by B4)
// ---------------------------------------------------------------------------------------

/// A session document with the sequence numbers a conditional write needs.
#[derive(Clone, Debug, PartialEq)]
pub struct VersionedDoc {
    pub source: Json,
    pub seq_no: i64,
    pub primary_term: i64,
}

/// Which message docs of a session to delete (`_delete_messages`, `sessions_app.py:547`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageScope {
    All,
    /// One subagent's messages.
    Agent(String),
    /// `is_sidechain: false`.
    MainOnly,
}

/// `EMBED_BATCH` (`sessions_app.py:76`): message docs embedded per provider call, also the
/// page size of maintenance's pending-embedding query (`sessions_maint.py:244-245`).
pub const EMBED_BATCH: usize = 128;

/// A message doc waiting for its vector (`_embed_docs` input, `sessions_app.py:923`).
#[derive(Clone, Debug, PartialEq)]
pub struct PendingEmbed {
    pub id: String,
    pub seq_no: i64,
    pub primary_term: i64,
    pub session_key: String,
    pub text: String,
}

/// Session store failures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// `ESUnavailable` (`sessions_app.py:264`): Elasticsearch did not answer usefully. The
    /// HTTP layer turns it into 503 `es_unavailable`; maintenance counts an error.
    Unavailable(String),
    /// `_Conflict` (`:298`): a conditional write lost (HTTP 409).
    Conflict,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Unavailable(m) => write!(f, "es unavailable: {m}"),
            StoreError::Conflict => f.write_str("conditional write lost"),
        }
    }
}

impl std::error::Error for StoreError {}

/// The conditional-write and purge helpers of `sessions_app.py` that `sessions_maint.py`
/// calls as `sa.<name>`. Everything else maintenance needs from Elasticsearch (paged
/// `_search`, `_bulk` updates, conditional `DELETE`, the stats document) goes through
/// `memory_core::EsBackend` directly.
///
/// Owner: B3. Consumers: B3 (the handlers), B4.
pub trait SessionStore: Send + Sync {
    /// The archive backend type.
    type Archive: ObjectStore;

    /// `_get_session` (`:275`): `None` when the doc does not exist. A malformed answer is
    /// `Unavailable` (fail closed).
    fn get_session(
        &self,
        session_key: &str,
    ) -> impl Future<Output = Result<Option<VersionedDoc>, StoreError>> + Send;

    /// `_put_session` (`:303`): never unconditional. With `cond = (seq_no, primary_term)` it
    /// is `if_seq_no`/`if_primary_term`; with `None` it is `_create`. A lost race is
    /// [`StoreError::Conflict`].
    fn put_session(
        &self,
        session_key: &str,
        doc: &Json,
        cond: Option<(i64, i64)>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// `_delete_messages` (`:547`): `_delete_by_query` with `conflicts=proceed`; returns the
    /// deleted count.
    fn delete_messages(
        &self,
        session_key: &str,
        scope: &MessageScope,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// `_embed_docs` (`:923`): embed in batches of 128 and attach the vectors with
    /// conditional updates. Never fails for a provider failure: the batch stays `pending`.
    fn embed_docs(&self, docs: &[PendingEmbed]) -> impl Future<Output = ()> + Send;

    /// `_is_purged_doc` (`:423`).
    fn is_purged_doc(&self, src: &Json) -> bool;

    /// `_purged_form` (`:517`): exactly `session_key`, `host`, `purged_at`, `purged_by`.
    fn purged_form(&self, src: &Json, purged_by: &str) -> Json;

    /// `_PURGED.discard` (`sessions_maint.py:231`): forget the in-process purge cache entry.
    fn forget_purged(&self, session_key: &str);

    /// `_archive_backend` (`:977`): `Ok(None)` when the archive is disabled; a bad
    /// configuration is 503 `archive_unavailable`.
    fn archive(&self) -> Result<Option<&Self::Archive>, HttpError>;
}

// ---------------------------------------------------------------------------------------
// Rust only: the session write journal (plan 4.6, section 5.7)
// ---------------------------------------------------------------------------------------

/// The 12 `op` values of a journal line (plan 4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOp {
    Ingest,
    Blob,
    State,
    MarkIncomplete,
    Purge,
    ClearPurged,
    Expire,
    Sweep,
    Embed,
    Remask,
    /// Undo write of a remask (original bytes put back). Appended best effort.
    Rollback,
    /// A server writer that lost to a purge deleting what it wrote. Appended best effort.
    Discard,
}

impl WriteOp {
    pub fn as_str(self) -> &'static str {
        match self {
            WriteOp::Ingest => "ingest",
            WriteOp::Blob => "blob",
            WriteOp::State => "state",
            WriteOp::MarkIncomplete => "mark_incomplete",
            WriteOp::Purge => "purge",
            WriteOp::ClearPurged => "clear_purged",
            WriteOp::Expire => "expire",
            WriteOp::Sweep => "sweep",
            WriteOp::Embed => "embed",
            WriteOp::Remask => "remask",
            WriteOp::Rollback => "rollback",
            WriteOp::Discard => "discard",
        }
    }
}

/// The journal could not be appended or synced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalError(pub String);

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "write journal: {}", self.0)
    }
}

impl std::error::Error for JournalError {}

/// Appends one `{ts, proc, op, session_key}` line to `SESSION_WRITE_JOURNAL` and fsyncs it,
/// reopening the path on every append. Called before the first write of an operation;
/// a forward operation whose append fails performs no write at all. Python has no
/// equivalent.
///
/// Owner: unassigned (spec, open question 1). Consumers: B3 (`proc=server`), B4
/// (`proc=maint`).
pub trait WriteJournal: Send + Sync {
    fn record(&self, op: WriteOp, session_key: &str) -> Result<(), JournalError>;
}

// ---------------------------------------------------------------------------------------
// B3: search and preview (sessions_search.py, C-SES-1 routes /search and /preview)
// ---------------------------------------------------------------------------------------

/// Session search and preview over the two session indices.
///
/// Owner: B3. Consumer: B3's own [`SessionsService`]; the trait lets the HTTP layer be
/// tested against a stub. All request validation errors are 400 `bad_request` (Python
/// `ValueError`); 404 `not_found`, 409 `unsupported_source`, 503 `es_unavailable` follow
/// `sessions_search.py:103-117`. Never log the query string or a snippet.
pub trait SessionSearch: Send + Sync {
    /// `search` (`sessions_search.py:503`): lexical, or hybrid with a 1.5 s query-embedding
    /// budget and a 256-entry LRU; `degraded: "bm25-only"` on embedding failure.
    fn search<E: EsBackend, M: Embedder>(
        &self,
        es: &E,
        embedder: &M,
        body: &Json,
        caller: &Caller,
    ) -> impl Future<Output = Result<Json, HttpError>> + Send;

    /// `preview` (`sessions_search.py:565`); `source_format` is the optional query value.
    fn preview<E: EsBackend>(
        &self,
        es: &E,
        session_key: &str,
        q: &str,
        caller: &Caller,
        source_format: Option<&str>,
    ) -> impl Future<Output = Result<Json, HttpError>> + Send;
}

// ---------------------------------------------------------------------------------------
// A1 -> B3: the gate's identity half (identity.py)
// ---------------------------------------------------------------------------------------

/// A request's headers, names as received.
pub type Headers = Vec<(String, String)>;

/// The verified identity the proxy injected (`parse_identity`, `identity.py:109`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub sub: String,
    pub client_id: String,
    pub grant: String,
    pub agent: String,
}

/// Why the gate refused before routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateDenied {
    /// `PROXY_SHARED_SECRET` unset: 403 `gate_unconfigured`.
    Unconfigured,
    /// Secret missing or wrong (`ProxyAuthError`): 401 `unauthenticated`.
    Unauthenticated,
}

/// The identity functions the sessions gate calls (`sessions_app.py:1556-1584`).
///
/// Owner: A1 (memory-core identity). Consumer: B3. The encoded-separator check on the raw
/// path and the route table are B3's (`contracts::sessions::ROUTES`).
pub trait SessionsGate: Send + Sync {
    /// `proxy_secret_configured` (`identity.py:570`).
    fn proxy_secret_configured(&self) -> bool;

    /// `require_proxy_secret` (`identity.py:90`) then `parse_identity` (`:109`): constant-time
    /// secret compare, then the three `X-Verified-*` headers.
    fn identity(&self, headers: &Headers) -> Result<Identity, GateDenied>;

    /// `authorize_session_scope` (`identity.py:540`): `Some(host)` when the first matching
    /// rule grants `scope`, where `host` is `None` for a host-less identity; `None` when
    /// denied (deny-all policy, unknown grant, unknown scope, no rule).
    fn authorize(&self, ident: &Identity, scope: &str) -> Option<Option<String>>;

    /// `_audit_token` (`identity.py:443`): sanitise a value to one token for `AUDIT` lines.
    fn audit_token(&self, value: &str) -> String;
}

// ---------------------------------------------------------------------------------------
// B3 -> A3: the HTTP surface (sessions_app.py routes, C-SES-1 to C-SES-9)
// ---------------------------------------------------------------------------------------

/// A request below the mount `/memory/sessions/v1`, as the server adapter hands it over.
#[derive(Clone, Debug)]
pub struct SessionsRequest {
    pub method: String,
    /// The raw request path as received, before percent-decoding and without the query
    /// string, relative to the mount (`/ingest`). The gate inspects it for `%2f`, `%5c`,
    /// `%2e` and dot segments (C-SES-2).
    pub raw_path: String,
    /// Decoded query pairs (`session_key`, `q`, `source_format`, ...).
    pub query: Vec<(String, String)>,
    pub headers: Headers,
    /// Up to `WIRE_MAX + 1` bytes read from the body: the service decides 413 `too_large`
    /// and 400 `bad_content_length` from this and the `Content-Length` header.
    pub body: Vec<u8>,
}

/// A response: status, headers (`Content-Type`, `X-Archive-Sha256`) and body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionsResponse {
    pub status: u16,
    pub headers: Headers,
    pub body: Vec<u8>,
}

/// Startup failures of the session indices (`SchemaMismatch`, `sessions_app.py:201`, or a
/// failed create).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexError(pub String);

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session indices: {}", self.0)
    }
}

impl std::error::Error for IndexError {}

/// The ten routes of `/memory/sessions/v1`, gate included.
///
/// Owner: B3. Consumer: A3 (`rust/crates/server` mounts it).
pub trait SessionsService: Send + Sync {
    /// The ASGI `app` (`sessions_app.py:1587`): gate, readiness (503 `index_unavailable`
    /// except `GET /status`), dispatch to the ten handlers. Never fails: every error is a
    /// response.
    fn handle(&self, req: SessionsRequest) -> impl Future<Output = SessionsResponse> + Send;

    /// `index_definitions` (`:144`): index name to (body, `_meta.schema`); must equal
    /// `es-indices-v2/memory-session*.json` (C-ES-1). `replicas` is `SESSION_INDEX_REPLICAS`.
    fn index_definitions(&self, replicas: u32) -> BTreeMap<String, (Json, String)>;

    /// `ensure_session_indices` (`:205`): create both indices when missing (403-tolerant when
    /// the index exists) and check `_meta.schema`.
    fn ensure_session_indices(&self) -> impl Future<Output = Result<(), IndexError>> + Send;

    /// `start_background` (`:242`, `_startup_loop` `:227`): retry `ensure_session_indices`
    /// every 30 s until ready, then flip readiness. Returns after spawning.
    fn start_background(&self);
}

// ---------------------------------------------------------------------------------------
// B4: maintenance (sessions_maint.py, C-MAINT-1)
// ---------------------------------------------------------------------------------------

/// The counts of one run (`_Run.counts` and `_Run.errors`, `sessions_maint.py:101`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunCounts {
    pub expired_sessions: u64,
    pub expired_messages: u64,
    pub expired_objects: u64,
    pub markers_swept: u64,
    pub markers_removed: u64,
    pub straggler_objects: u64,
    pub straggler_messages: u64,
    pub embed_attempted: u64,
    pub remasked_sessions: u64,
    pub remasked_messages: u64,
    pub remasked_objects: u64,
    pub remask_skipped: u64,
    pub errors: u64,
}

/// What `run` returns (`{"status", "errors", ...counts}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunSummary {
    /// `SESSION_MAINT_LOCK` was held: nothing touched.
    Locked,
    /// `errors == 0` is `ok`, otherwise `errors`.
    Done(RunCounts),
}

impl RunSummary {
    /// The process exit code (`main`, `sessions_maint.py:502`): 1 when any error counted.
    pub fn exit_code(&self) -> i32 {
        match self {
            RunSummary::Done(c) if c.errors > 0 => 1,
            _ => 0,
        }
    }
}

/// The daily retention, sweep, embedding retry, remask and record run.
///
/// Owner: B4. Consumer: the `ai-memory-session-maint` binary's `main`. The step functions
/// (`expire_sessions`, `sweep_markers`, `retry_embeddings`, `remask`, `record_run`) are
/// B4-internal and tested through this trait and the `maint` suite.
pub trait Maintenance: Send + Sync {
    /// `run_once` (`:464`): the five steps in order, each failure counted and the run going
    /// on. `now` is seconds since the epoch.
    fn run_once(&self, now: f64) -> impl Future<Output = RunCounts> + Send;

    /// `run` (`:489`): take the exclusive lock at `lock_path` (default `SESSION_MAINT_LOCK`),
    /// exit `Locked` without touching ES when it is held.
    fn run(&self, now: f64, lock_path: &str) -> impl Future<Output = RunSummary> + Send;
}

/// `main` (`sessions_maint.py:502`) accepts exactly `run`; anything else exits 64
/// (`contracts::maint::EXIT_USAGE`). Not a trait: a free function in B4's binary.
pub const MAINT_ONLY_ARG: &str = "run";
