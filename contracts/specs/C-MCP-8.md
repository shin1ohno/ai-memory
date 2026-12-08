# C-MCP-8: Provenance and the destructive-op matrix

Plan section 2.1. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

Provenance is built only from `X-Verified-Grant`, `X-Verified-Sub`, `X-Verified-Client-Id`; tool arguments
cannot set it. `agent` is client_id for client_credentials (`unknown-client` when empty) and sub otherwise
(`unknown-user` when empty). Source classes: facts written by an authorization_code caller are
`user-stated`, by any other caller `tool-output`; knowledge written by remember and every ingest is
`tool-output`; episodes `reflection`; a revision is `user-stated` for an authorization_code caller and
`tool-output` otherwise, whatever the type, so `user-stated` knowledge chunks exist.

forget(id) and revise check the target against this matrix: a `user-stated` target only by
authorization_code; authorization_code anything else; client_credentials only targets whose
`provenance.agent` is its own client_id; anything else denied. A forget(id) or revise whose target the
matrix denies is a tool error. forget(id) of an id that does not exist answers `superseded_count: 0`;
revise of one is a tool error `id <id> not found`.

forget by `(dataset, doc_key)` supersedes the live knowledge chunks with that dataset and doc_key. For a
client_credentials caller only the chunks whose `provenance.agent` is its client_id are matched.

With PROXY_SHARED_SECRET set, a request without the matching `X-Proxy-Secret` gets no identity: every
tools/call is refused before the tool runs, with the text in C-MCP-6.

## Python reference

- `memory-mcp/identity.py:90-139 (secret check, parse_identity, build_provenance)`
- `memory-mcp/identity.py:142-158 (authorize_supersede)`
- `memory-mcp/server.py:187-302 (source classes, revise, forget)`
- `memory-mcp/es_backend.py:1022-1098 (supersede, revise)`

## Test

case `provenance_matrix`: stamping with forged arguments, and 3 target classes x 3 callers.

## Known defects

The Python server never calls authorize_supersede on forget by `(dataset, doc_key)`. Only a
client_credentials caller is narrowed to its own `provenance.agent`; any other grant, a missing grant
header included, supersedes every matching chunk, `user-stated` ones too, unless CLIENT_POLICY refuses the
call first. The Rust implementation does not reproduce this: it applies the authorize_supersede matrix
above to every matching chunk. If any matching chunk is not permitted, the whole call is refused with the
C-MCP-6 `policy_denied:` text and nothing is superseded. https://github.com/shin1ohno/ai-memory/issues/49
