# C-ES-2: REST semantics

Plan section 2.4. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

Per tool the method, path, query and body sent to ES are those in `contracts/golden/C-ES-2/`. In
particular:

- single-document writes (`POST /<index>/_doc`) with `refresh=wait_for`;
- bulk with `refresh=true`;
- the tag union as `POST /<index>/_update/<id>?refresh=wait_for&retry_on_conflict=3`;
- superseding a whole knowledge document as `_update_by_query` with `refresh=true&conflicts=proceed`;
- superseding a single document as `POST /<index>/_update/<id>?refresh=true`;
- recall: the BM25 search runs concurrently with the query embedding; the kNN search (`k` = fetch,
  `num_candidates` = 10 x fetch) runs after both finish and is skipped when the embedding is
  unavailable;
- the fire-and-forget use_count bump on the top three hits as `POST /memory-all/_update_by_query` with
  `conflicts=proceed` and no refresh; its errors are ignored.

With `CLAUDE_RERANK` on (off by default), the top three for the bump are taken after the rerank. With
`CLAUDE_ENRICH` on (off by default), written documents can carry an `enrichment` object (C-MCP-4). No
request path or query changes.

## Python reference

- `memory-mcp/es_backend.py:280-365`
- `memory-mcp/es_backend.py:593-710,715-1150,1321-1346`

## Test

case `rest_semantics` over the C-MCP-4 scenario.
