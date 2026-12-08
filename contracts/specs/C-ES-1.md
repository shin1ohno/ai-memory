# C-ES-1: Index definitions

Plan section 2.4. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

The server creates six indices whose bodies equal `es-indices-v2/*.json` (the session indices' replica
count comes from SESSION_INDEX_REPLICAS, default 1). At startup, in the blocking path, it PUTs the four
content indices (memory-fact, memory-knowledge, memory-episode, memory-stats) and adds `memory-all` over
memory-fact, memory-knowledge and memory-episode only (C-ES-5). The two session indices are PUT by a
background loop that never blocks startup and retries until it succeeds, waiting `min(30 * attempt, 300)`
seconds between attempts; it then checks their `_meta.schema` (`session/1`, `session-message/1`).

The content indices are not `dynamic: strict`: the optional `enrichment` object written when
`CLAUDE_ENRICH` is on (off by default, C-MCP-4) has no explicit mapping in the index bodies.

## Python reference

- `memory-mcp/es_backend.py:368-458 (_ANALYSIS, _common_props, _INDEX_DEFS)`
- `memory-mcp/es_backend.py:497-548 (ensure_indices, _ensure_alias)`
- `memory-mcp/sessions_app.py:144-251 (index_definitions, ensure_session_indices, _startup_loop)`
- `es-indices-v2/*.json`

## Test

case `index_definitions`.

## Notes

The round-trip suite ran against ES 9.4.2. The repository pins no ES version.
