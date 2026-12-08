# C-MCP-5: remember routing

Plan section 2.1. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

`type` is `fact`, `knowledge`, `episode` or `auto`. `auto` routes to `episode` when the content has a date
or a first-person/session marker and to `knowledge` otherwise, never to `fact`. The response carries
`action`, `id`, `routed_type`, `reason`, and for facts `reconcile_status`; a fact that already exists
(content_hash) is a `noop` with the existing id, and new tags on it are unioned in and reported as
`tags_added`.

Knowledge is an ingest into dataset `notes` with `doc_key = content_hash(content)`, so re-saving the same
text supersedes the earlier version; omitting tags keeps the superseded version's tags. Its `action` is
always `added`, also for a re-save of identical text (never `noop`). Its `id` is the new document id, or a
`job_id` when the content chunks to more than 40 chunks (the background path of ingest).

An unknown type answers `action: "noop"`, `id: null`, `routed_type: <type>` with
`reason: "unknown type <repr>"`, where `<repr>` is Python's `repr` of the string: single quotes, or
double quotes when the value contains a single quote and no double quote.

With `CLAUDE_ENRICH` on (off by default), new fact, knowledge and episode documents gain an `enrichment`
object, and with `CLAUDE_ENRICH_EMBED` also on their embedding input is prefixed with its context header
(C-EMB-1). The response shape does not change.

## Python reference

- `memory-mcp/server.py:126-138 (auto routing)`
- `memory-mcp/server.py:179-248 (remember)`
- `memory-mcp/es_backend.py:715-784 (remember_fact, dedup and tag union)`
- `memory-mcp/es_backend.py:61,787-825 (ingest_document, 40-chunk job threshold)`

## Test

case `remember_routing`: 4 types x (new, tagged, duplicate) + a dated auto + an unknown type.
