# C-ES-3: Ranking and chunking

Plan section 2.4. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

RRF with k=60 over the BM25 and kNN legs (each `max(50, 5*top_k)`; a hit at 0-based rank r adds
`1/(61+r)`), multiplied by a gaussian freshness `exp(-0.5*(age_days/offset)^2)` (offset 30 days for
episodes, 180 otherwise, on `last_used_at` or else `provenance.written_at`; the age is absolute, and a
missing or unparseable timestamp gives 1.0) and `min(1+0.2*log10(1+use_count), 1.4)`. One hit per
document: a chunk replaces the document's current best only with a strictly higher composite, so on a tie
the chunk met first in RRF order (BM25 leg first) is kept; the final sort by composite is stable. Chunks
are 1200-character windows with 150 overlap preferring paragraph, line, sentence, space breaks past half
the window; `content_hash` is md5 of the text.

With `CLAUDE_RERANK` on (off by default), Claude may reorder the first `RERANK_TOP_N` (default 20)
documents after the composite sort, so the final order is no longer composite order (C-MCP-4). The
reorder happens only when `MEMORY_DATA_CLASS=personal` and no candidate is work-sensitive.

## Python reference

- `memory-mcp/scoring.py:27-118`
- `memory-mcp/es_backend.py:117-146`
- `memory-mcp/es_backend.py:660-677 (RRF, composite, one hit per doc_id, rerank)`
- `memory-mcp/rerank.py:79-90,129-159`

## Test

case `ranking`: 3 queries over 50 seeded documents (scores to 6 decimals) and a 30-paragraph ingest.
