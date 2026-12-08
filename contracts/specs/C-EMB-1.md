# C-EMB-1: Embedding client

Plan section 2.7. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

`EMBEDDING_PROVIDER=voyage` (default) posts `{model, input, input_type: document|query, output_dimension}`
to `VOYAGE_ENDPOINT/embeddings` (default `https://api.voyageai.com/v1`) with
`Authorization: Bearer <VOYAGE_API_KEY>`; `openai` (compared case-insensitively) posts
`{model, input, dimensions}` to the same URL with the same header. Any other provider value gets the
Voyage body. `model` is `EMBEDDING_MODEL`, default `voyage-4-large`; the dimension is
`EMBEDDING_DIMENSIONS`, default 1024. Timeouts: connect 5 s, read 30 s.

Vectors are ordered by the response's `index`. A 5xx, a timeout or a connection failure is retried once
after 0.5 s; a 4xx is not retried. Either way the final failure makes the embedding unavailable, which
recall turns into `degraded: "bm25-only"` (C-MCP-4) and a write turns into a tool error. Inputs are sent in
batches of at most 128.

With `CLAUDE_ENRICH` and `CLAUDE_ENRICH_EMBED` both on (both off by default), each document input is sent
as `<context_header>\n\n<text>`, where the header comes from the write's enrichment (C-MCP-4); the stored
`content` does not change. Query embeddings are never prefixed.

## Python reference

- `memory-mcp/voyage.py:27-107`
- `memory-mcp/es_backend.py:567-572 (_embed_inputs)`

## Test

case `embeddings`.

## Notes

The plan's "129 inputs -> 2 batches" is exercised with a document that chunks to 145 inputs (128 + 17).

Changed by #41 (0d44015): the default model was `voyage-3-large` at `612b1cb`. The Voyage half of the case
runs with the default model, so `contracts/golden/C-EMB-1/embeddings.embeddings.json` (captured at
`612b1cb`) still records `voyage-3-large`.
