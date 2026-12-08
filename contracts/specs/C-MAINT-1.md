# C-MAINT-1: Session maintenance run

Plan section 2.7. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **partial**.

## Contract

`sessions_maint.py run` is the only accepted invocation (anything else exits 64). A held flock
(`SESSION_MAINT_LOCK`) exits 0 without touching ES. A run does these steps in order; a failure inside one
is counted as an error and the run goes on.

1. Retention. Each session whose `updated_at` is older than SESSION_RETENTION_DAYS (365) and that is not
   purged is re-read and, if still idle, flipped to the purged form with a conditional write
   (`purged_by: "retention"`; a writer that got there first wins and the session is left alone). Its
   archive objects (when a backend is configured) and its messages are deleted. When the archive is
   usable, the marker doc is then deleted in the same run, so no marker remains and the key can be
   ingested again. Only when the archive is configured but unusable does the marker stay.
2. Marker sweep. Every purge marker, young or old, has its leftover messages and archive objects deleted
   again. When the archive is usable, a marker older than SESSION_MARKER_DAYS (30) is removed.
3. Pending embeddings. Message docs with `embedding_status: pending` and text are embedded again through
   the ingest path, 128 per batch, at most SESSION_MAINT_EMBED_BATCHES (50) batches. A provider failure
   leaves them pending and is not an error.
4. Re-mask. Sessions whose `redact_version` is older than the current ruleset are re-masked: messages
   first, then the archive objects, then the session doc, whose `redact_version` marks completion. It
   needs the key in SESSION_REDACT_KEY_FILE: when a session needs re-masking and the key is unusable, the
   step stops and counts an error. An object
   that no longer matches its sha256 skips the session; when the session doc changed meanwhile or a step
   fails, every rewritten object is put back as it was.
5. Record. A `memory-stats` document with `run_kind=session-maint`, `expired_deleted`, `errors`,
   `loop_lag_ms`, `host`, `written_at`.

Any counted error exits 1.

## Python reference

- `memory-mcp/sessions_maint.py:33-41,64-65`
- `memory-mcp/sessions_maint.py:147-237 (retention, marker sweep)`
- `memory-mcp/sessions_maint.py:240-267 (pending embeddings)`
- `memory-mcp/sessions_maint.py:270-431 (re-mask, rollback)`
- `memory-mcp/sessions_maint.py:437-512 (record, run, main)`
- `systemd/memory-session-maint.service:17,20`

## Test

case `session_maint`.

## Notes

Boundaries are tested 30 s either side, not ±1 s: the suite cannot fix the CLI's clock.
