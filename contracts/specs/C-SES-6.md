# C-SES-6: Ingest protocol

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **partial**.

## Contract

Request `{client:{host, redact_version}, file:{session_id, project_dir, jsonl_path, source, kind, [agent_id,
parent_session_id], [source_format]}, segment:{generation, offset, end_offset, sha256, lines}}`.
`client.host` must be the caller's host (403 `host_mismatch`), and so must the host of an existing session
doc with that key (403 `host_mismatch`); an unsupported `redact_version` is 400
`unsupported_redact_version`. `source` is `claude` (default), `codex` (project_dir must start with
`codex-`) or `agy`.

An `agy` file needs `source_format` `agy-text/1`, `kind` `main`, a lower-case UUID `session_id`,
`project_dir` `agy-<session_id>` and `jsonl_path` `agy:<session_id>`, else 400 `invalid_request`. A
non-agy file that uses the agy namespace (`project_dir` starting `agy-`, `jsonl_path` starting `agy:`, or
`source_format` `agy-text/1`) is 400 `invalid_request`. Records that fail the agy validation are 422
`invalid_agy_record` with `lines`.

Checks on the segment run in this order: the strict line scan, where any bad line is 422 with error
`invalid_line` or `unmasked_secret` (when the detector found a secret) plus `lines` and `kinds`; then
`segment.sha256`, the sha256 of the lines each followed by `\n` (422 `sha256_mismatch`). So a segment with
a bad line answers 422 for the line even when its sha256 is also wrong.

Success answers exactly `session_key`, `indexed`, `next_offset`, `archive`. A retry of an accepted segment
answers the same, and every later chunk of that generation is dropped from the session doc. Within a
generation only the next offset is accepted (else 409 `offset_mismatch` with `expected_offset`); an older
generation is 409 `stale_generation` with `expected_offset: 0` and `generation: <current>`; a newer one only
at offset 0 (else 409 `offset_mismatch` with `expected_offset: 0`). A subagent stream has its own cursor.
Chunk entries of an agy session carry `agy_last_step_idx`, and an agy session's `archive_complete` is
always false. With no archive backend configured and no `SESSION_ARCHIVE_BACKEND=none`, main segments are
503 `archive_unavailable`.

## Python reference

- `memory-mcp/sessions_app.py:999-1237 (ingest)`
- `memory-mcp/sessions_parse.py:23-25,57-60 (AGY_FORMAT, is_agy_session)`
- `memory-mcp/sessions_archive.py:292-300 (archive_disabled)`
- `session-search:ccs/ingest.py:10,355-358`

## Test

case `ingest_protocol` with `SESSION_ARCHIVE_BACKEND=none` (and unset for the 503).

## Notes

Not exercised yet: archive-dependent parts (the same object id on retry, invalidation of later chunks in the archive) need a fake S3/GCS; see C-SES-8. The agy rules are not in the case.
