# Sessions seam: the internal trait boundary of `sessions` and `session-maint`

Plan section 4.6 (streams B1 to B4) and 5.7. This file is the prose side of
`rust/crates/sessions/src/seam.rs`; the two are changed together. It is not an external contract
(those are `specs/C-*.md`): it fixes how the Rust session crates are cut, so that B1 (parse, redact,
codex), B2 (archive, sigv4), B3 (app, search) and B4 (session-maint) can be written in parallel against
stubs. Python reference: main at `102ba40` (`memory-mcp/` line numbers below are at that commit).

Each trait lists its owner (the stream that implements it) and its consumers (the streams that call it
and therefore compile against a stub of it). Errors are the enum named in the Error column; the Python
exception classes they stand for are in the doc comments of `seam.rs`.

## Rules the seam keeps

- Traits are written `fn f(&self, ..) -> impl Future<Output = ..> + Send` like `memory_core::EsBackend`;
  no runtime crate appears in a signature. A trait is not object safe; where Python picks a backend at run
  time the trait has an associated type (`ArchiveConfig::Store`, `SessionStore::Archive`).
- Elasticsearch documents stay `serde_json::Value` (`Json`): C-ES-1 freezes their shape, not Rust types.
- Elasticsearch is reached through `memory_core::EsBackend` and embeddings through
  `memory_core::Embedder`; the seam adds no HTTP client type.
- Constants that C-* specs already freeze live in the `contracts` crate (`contracts::sessions`,
  `contracts::maint`, `contracts::es`); the seam repeats a constant only when the contracts crate has none
  (`REDACT_MAX_*`, `ARCHIVE_*`, `EMBED_BATCH`).
- `sessions/Cargo.toml` needs `ai-memory-core` (lib `memory_core`) and `serde_json`; the seam itself uses
  nothing else (checked with a scratch crate against `rust/Cargo.lock`).

## Traits

### Redactor (B1 owns; B3 and B4 consume) — error `RedactError`

| Method | Python source | Notes |
|---|---|---|
| `ruleset_version` | `memory-mcp/session_redact.py:40` | `r1` |
| `supports` | `session_redact.py:41`, used `sessions_app.py:1011` | |
| `load_key` | `session_redact.py:49` | B4 remask; `KeyMissing` fails closed |
| `redact_text` | `session_redact.py:237` | B4 remask (`sessions_maint.py:319,373,394`) |
| `redact_record` | `session_redact.py:331` | B4 remask (`sessions_maint.py:305`) |
| `detect_record` | `session_redact.py:343` | B3 scan; `check` carries the 2 s budget (`sessions_app.py:781`) |
| `detect_text` | `session_redact.py:356` | B3 `/blob` and `jsonl_path` (`sessions_app.py:1064,1259`) |

Gate: `memory-mcp/conformance/session_redact_r1.jsonl` (C-SES-4), every vector byte for byte.

### CodexNormalizer and CodexIndex (B1 owns; B1's Parser consumes) — no error type

| Method | Python source | Notes |
|---|---|---|
| `interactive_entrypoints` | `memory-mcp/session_codex.py:13` | feeds `INTERACTIVE_ENTRYPOINTS`, `sessions_parse.py:51` |
| `is_codex` | `session_codex.py:16` | |
| `text_content` | `session_codex.py:20` | |
| `new_index` | `session_codex.py:30-41` | `IndexState(session_id, saved)` |
| `CodexIndex::accept` | `session_codex.py:43` | |
| `CodexIndex::state` | `session_codex.py:41` | stored by B3 as `codex_state` between segments |
| `normalize` | `session_codex.py:73` | |

### Parser (B1 owns; B3 consumes) — error `AgyValidationError`

| Method | Python source | Notes |
|---|---|---|
| `parser_version` | `memory-mcp/sessions_parse.py:23` | `p3`, reported by `/status` (`sessions_app.py:1503`) |
| `agy_format` | `sessions_parse.py:24` | `agy-text/1` |
| `is_agy_uuid` | `sessions_parse.py:25`, used `sessions_app.py:1024` | |
| `is_agy_session` | `sessions_parse.py:57` | also `sessions_search.py:582` |
| `validate_source_records` | `sessions_parse.py:83` | 422 `invalid_agy_record` |
| `validate_agy_segment` | `sessions_parse.py:98` | returns the last step index |
| `parse_lines` | `sessions_parse.py:288`, `_parse_agy_lines` `:254` | C-SES-6; request `ParseRequest`, output `ParseOutput` |
| `merge_session` | `sessions_parse.py:430` | |
| `choose_resume_cwd` | `sessions_parse.py:415` | |
| `encode_cwd` | `sessions_parse.py:145` | |
| `doc_id` | `sessions_parse.py:150` | message doc `_id` |
| `cap_bytes` | `sessions_parse.py:166`, used `sessions_app.py:942` | embedding text cap |

Data types: `SessionDelta` is `_new_delta` (`sessions_parse.py:248`), `ParseCounters` is `new_counters`
(`sessions_parse.py:243`).

### SigV4 (B2 owns; B2's S3 backend consumes) — no error type

| Method | Python source | Notes |
|---|---|---|
| `sha256_hex` | `memory-mcp/sessions_sigv4.py:27` | |
| `canonical_query` | `sessions_sigv4.py:31`, used `sessions_archive.py:245` | |
| `sign_headers` | `sessions_sigv4.py:81`, used `sessions_archive.py:246` | `amz_date` is an argument |

### ArchiveNames, ArchiveCodec, ObjectStore, ArchiveConfig (B2 owns; B3 and B4 consume) — error `ArchiveError`, `ArchiveConfigError`

| Method | Python source | Notes |
|---|---|---|
| `ArchiveNames::object_name` | `memory-mcp/sessions_archive.py:75` | B3 ingest, blob, reads, purge; B4 `sessions_maint.py:167,359,362` |
| `ArchiveNames::is_valid_host` | `sessions_archive.py:43` | B4 `sessions_maint.py:226` |
| `ArchiveNames::is_valid_session_id` | `sessions_archive.py:44` | `sessions_app.py:78` |
| `ArchiveNames::is_valid_tool_result_name` | `sessions_archive.py:45` | `sessions_app.py:81` |
| `ArchiveNames::is_valid_session_key` | `sessions_archive.py:46` | `sessions_app.py:79` |
| `ArchiveCodec::compress` | `sessions_archive.py:123` | zstd level 3, content size in the frame |
| `ArchiveCodec::decompress` | `sessions_archive.py:127` | cap `ARCHIVE_MAX_CHUNK_OUTPUT` (`:52`); over the cap is `Corrupt` |
| `ObjectStore::put` | `sessions_archive.py:198` (GCS), `:261` (S3) | |
| `ObjectStore::get` | `sessions_archive.py:204`, `:264` | 404 is `NotFound` |
| `ObjectStore::delete` | `sessions_archive.py:209`, `:269` | a missing object succeeds |
| `ObjectStore::list` | `sessions_archive.py:214`, `:274` | paged |
| `ArchiveConfig::disabled` | `sessions_archive.py:292` | `SESSION_ARCHIVE_BACKEND=none` only |
| `ArchiveConfig::backend_from_env` | `sessions_archive.py:300` | a typo is an error, never "disabled" |

Mapping used by B3 (`sessions_app.py:1384-1392`): `NotFound` is 409 `archive_incomplete`, `Unavailable` is
503 `archive_unavailable`, `Corrupt` is 409 `archive_tampered`, `InvalidName` is 400 `invalid_name`
(`sessions_app.py:1612`). C-SES-8 owns the wire behaviour; Python and Rust read each other's objects.

### SegmentCodec (B3 owns; B4 consumes `canonical_line`) — errors `BadLine`, `OverBudget`

| Method | Python source | Notes |
|---|---|---|
| `strict_load` | `memory-mcp/sessions_app.py:703` | duplicate keys, constants, surrogates, depth 64 |
| `canonical_line` | `sessions_app.py:736` | B4 remask `sessions_maint.py:305` |
| `scan_segment` | `sessions_app.py:747` | generic over `Redactor`; `deadline` is the C-SES-3 2 s budget |

### SessionStore (B3 owns; B3 handlers and B4 consume) — error `StoreError`

The helpers `sessions_maint.py` calls as `sa.<name>` (16 distinct names; the ones that are not methods are listed under "Out of seam" for
maintenance).

| Method | Python source | Notes |
|---|---|---|
| `get_session` | `memory-mcp/sessions_app.py:275` | B4 `sessions_maint.py:192,209,344` |
| `put_session` | `sessions_app.py:303` | `Conflict` is `_Conflict` (`:298`) |
| `delete_messages` | `sessions_app.py:547` | `MessageScope::{All, Agent, MainOnly}` |
| `embed_docs` | `sessions_app.py:923` | B4 `sessions_maint.py:261-267`; `EMBED_BATCH` is `sessions_app.py:76` |
| `is_purged_doc` | `sessions_app.py:423` | |
| `purged_form` | `sessions_app.py:517` | |
| `forget_purged` | `sessions_app.py:410` (`_PURGED`), used `sessions_maint.py:231` | in-process purge cache |
| `archive` | `sessions_app.py:977` | `Ok(None)` is "archive disabled" |

Maintenance's other Elasticsearch traffic (`sessions_maint.py:119-132` paged search, `:147` conditional
delete, `:328` remask bulk, `:437` stats document) goes through `memory_core::EsBackend` directly, as
`sa._es` does in Python (`sessions_app.py:268`).

### WriteJournal (owner unassigned; B3 and B4 consume) — error `JournalError`

| Method | Python source | Notes |
|---|---|---|
| `record(op, session_key)` | none (Rust only, plan 4.6) | 12 `op` values (`WriteOp`); fsync; reopen the path per append |

### SessionSearch (B3 owns; B3's service consumes) — error `HttpError`

| Method | Python source | Notes |
|---|---|---|
| `search` | `memory-mcp/sessions_search.py:503` | generic over `EsBackend`, `Embedder`; 1.5 s embed budget (`:55`) |
| `preview` | `sessions_search.py:565` | |

### SessionsGate (A1 owns; B3 consumes) — error `GateDenied`

| Method | Python source | Notes |
|---|---|---|
| `proxy_secret_configured` | `memory-mcp/identity.py:570` | C-SES-2: unset is 403 `gate_unconfigured` |
| `identity` | `identity.py:90` and `:109` | secret missing or wrong is 401 `unauthenticated` |
| `authorize` | `identity.py:540` | C-SES-7; `Some(host)`, `None` host for a host-less identity |
| `audit_token` | `identity.py:443` | `AUDIT sessions_deny` line (`sessions_app.py:1580`) |

### SessionsService (B3 owns; A3's server consumes) — error `IndexError`

| Method | Python source | Notes |
|---|---|---|
| `handle` | `memory-mcp/sessions_app.py:1587` (`app`), `:1556-1584` (`gate`), `:1546` (`_route_path`) | C-SES-1 to C-SES-3, C-SES-6 to C-SES-9; all ten handlers (`:999-1500`) are reached only through it |
| `index_definitions` | `sessions_app.py:144` | equals `es-indices-v2/memory-session*.json` (C-ES-1) |
| `ensure_session_indices` | `sessions_app.py:205` | |
| `start_background` | `sessions_app.py:242`, `_startup_loop` `:227` | called by the server at startup (`server.py:369`) |

Request and response types (`SessionsRequest`, `SessionsResponse`) carry the raw path (the gate checks
encoded separators on it) and the body bytes read up to `WIRE_MAX + 1`.

### Maintenance (B4 owns; the `ai-memory-session-maint` binary consumes) — result `RunSummary`

| Method | Python source | Notes |
|---|---|---|
| `run_once` | `memory-mcp/sessions_maint.py:464` | C-MAINT-1 steps 1 to 5 in order; each failure counted |
| `run` | `sessions_maint.py:489` | flock on `SESSION_MAINT_LOCK`; held lock is `Locked`, exit 0 |
| `RunSummary::exit_code` | `sessions_maint.py:502-512` (`main`) | exit 1 when `errors > 0`; usage error 64 is `contracts::maint::EXIT_USAGE` |

## Out of seam (Python public or module-level names that no trait carries)

Each is internal to the stream named, or a constant already in the `contracts` crate. Verified by
`grep -n 'sessions_parse\.\|session_codex\.\|sessions_archive\.\|sessions_sigv4\.\|session_redact\.'` over
`sessions_app.py`, `sessions_search.py`, `sessions_maint.py` and `sa\.` over `sessions_maint.py`: every
cross-module name those greps return is in a trait above or in this list.

| Module | Names | Why |
|---|---|---|
| `sessions_parse.py` | `strip_noise` (`:154`), `head_tail` (`:173`), `_extract` (`:192`), `_tool_result_text`, `_agy_path`, `_agy_timestamp`, `_truncate_title`, `NOISE_TAGS`, `TITLE_PRIORITY` and the other module constants | called only inside the module (B1) |
| `session_redact.py` | every `_`-prefixed rule, `PLACEHOLDER_RE`, `MAX_KEY_NAME_CHARS`, `OVERSIZE`, `_MAX_PASSES` | rules are B1-internal; `tables.rs` is generated, not seam |
| `sessions_sigv4.py` | `canonical_request` (`:47`), `string_to_sign` (`:55`), `signing_key` (`:59`), `authorization` (`:66`) | called only by `sign_headers` |
| `sessions_archive.py` | `GCSBackend` (`:162`), `S3Backend` (`:231`) internals, `MemoryBackend` (`:325`), `_check` (`:153`) | B2 implements `ObjectStore`; `MemoryBackend` becomes a `#[cfg(test)]` fake in B2 that B3 and B4 tests may use inside the crate |
| `sessions_search.py` | `parse_request` (`:162`), `*_body` builders (`:274-336`), `recency_nudge` (`:350`), `session_ranks` (`:360`), `EmbeddingCache` (`:374`), `embed_query_bounded` (`:414`), `_recent`, `_mget_sessions`, `_hit_counts` | B3-internal behind `SessionSearch` |
| `sessions_app.py` | `make_session_key` (`:134`), `_session_lock`, `_flip_purged` (`:525`), `_guarded_put_session` (`:482`), `_put_object_verified` (`:457`), `_purged_now` (`:427`), `_bulk_index` (`:328`), `_bulk_embed_updates` (`:358`), `_update_session` (`:318`), `_count` (`:563`), body helpers (`:573-629`), `_Slots` admission (`:800-895`), `_schedule_embedding` (`:962`), the ten handlers | B3-internal behind `SessionsService`; maintenance does not call them |
| `sessions_maint.py` | `expire_sessions` (`:179`), `sweep_markers` (`:217`), `retry_embeddings` (`:240`), `remask` (`:270`), `_remask_one` (`:339`), `_rollback*` (`:414-431`), `record_run` (`:437`), `_pages`, `_search`, `_delete_doc_if`, `_Run` (`:101`), `main` (`:502`) | B4-internal behind `Maintenance`; `RunCounts` is `_Run.counts` |
| `sa.` names of maintenance | `SESSION_INDEX`, `MESSAGE_INDEX` | `contracts::es::SESSION_INDEX`, `SESSION_MESSAGE_INDEX` |
| `sa.` names of maintenance | `ESUnavailable`, `_Conflict`, `HTTPError` | `StoreError::Unavailable`, `StoreError::Conflict`, `HttpError` |
| `identity.py` | everything except the four rows of `SessionsGate` (tool policy, supersede, provenance) | A1 and the MCP side, not sessions |

## Open questions

1. `WriteJournal` has no file owner in the plan 4.6 table (B1 to B4 own `parse`, `redact`, `codex`,
   `archive`, `sigv4`, `app`, `search` and `session-maint/**`). Both `proc=server` (B3) and `proc=maint`
   (B4) append to `/var/lib/ai-memory/session-writes.jsonl`. Proposal: B3 owns `sessions/src/journal.rs`
   and B4 uses it through this trait; the manifests worker adds `pub mod journal;`. A decision is needed
   before B3 starts.
2. `SessionsRequest::body` is read by the server adapter up to `WIRE_MAX + 1` bytes, so the service
   decides 413 `too_large` and 400 `bad_content_length` (C-SES-3) from the bytes and the
   `Content-Length` header. If A3 prefers to stream, the type changes to a body reader; no other trait
   depends on it.
3. `Caller` and `Identity` are declared here as the fields `sessions_app.py` reads. If A1's
   `memory-core` identity module declares its own types, a `From` impl maps them; the fields must not
   change.
4. `Parser::parse_lines` returns `docs` as `Json`. A typed message-doc struct is possible after B1 lands
   the shape; changing it then touches B3 only.
5. The ES document type of `SessionDelta.updated_at` and `started_at` is `String` (ISO 8601 as stored);
   the lexicographic comparison at `sessions_app.py:1203` relies on that.
