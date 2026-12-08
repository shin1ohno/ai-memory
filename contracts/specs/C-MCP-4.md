# C-MCP-4: Tool responses

Plan section 2.1. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

For a fixed store the eight tools return the shapes recorded in `contracts/golden/C-MCP-4/`. In
particular: recall hits carry `id`, `doc_id`, `chunk_index`, `dataset`, `doc_key`, `content`, `type`
(renamed from the stored `memory_type`), `score`, `tags`, `provenance`, `superseded:false`; at most one hit
per document; `degraded: "bm25-only"` appears only when the query embedding is unavailable (the embedding
client gave up, C-EMB-1). Any other failure of either leg is a tool error, not a degraded answer. get
returns the `_source` minus `embedding`, plus `id` and `chain` (`[]` unless `include_chain`); when the id
is a document id (equal to the stored `parent_id`) and its chunks are found, `content` is the joined
document and `chunk_count` is added. An id that does not exist is a tool error with message
`id <id> not found`. browse returns `items`, `total`, `truncated`, `total_is_lower_bound`. memory_stats
returns `counts`, `raw_backlog`, `keeper`, `ingest_jobs`. revise returns `new_id`; forget
`superseded_count`.

Opt-in features, off by default (each switch is on only when its value, stripped and lower-cased, is `1`
or `true`):

- `CLAUDE_RERANK`: recall asks Claude to reorder the first `RERANK_TOP_N` (default 20) candidates after
  composite sorting and before `top_k` is applied. Hit set and order can change; each `score` stays the
  composite value, so scores are no longer in descending order. The call is skipped, and the order kept,
  unless `MEMORY_DATA_CLASS=personal` and no candidate is work-sensitive, and on any failure.
- `CLAUDE_ENRICH`: documents written by remember, ingest and revise can carry an extra `enrichment`
  object (`tags`, `summary`, `context_header`, `model`), so get and browse results can contain it. recall
  hits do not.

## Python reference

- `memory-mcp/server.py:144-176 (recall rename-only pass-through, degraded)`
- `memory-mcp/es_backend.py:551-572 (switches, enrichment)`
- `memory-mcp/es_backend.py:593-710 (recall)`
- `memory-mcp/es_backend.py:1152-1170 (get)`
- `memory-mcp/es_backend.py:1234-1277 (browse)`
- `memory-mcp/es_backend.py:1280-1318 (stats)`
- `memory-mcp/rerank.py:63-90,129-159`, `memory-mcp/enrich.py:47-71`

## Test

case `tool_responses` (an 18-step scenario over all tools, plus a degraded recall); goldens `contracts/golden/C-MCP-4/`. The suite runs with the opt-in features off.
