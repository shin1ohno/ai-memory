# C-MCP-6: Error text prefixes

Plan section 2.1. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

A CLIENT_POLICY refusal is a tool result with `isError: true` whose text is exactly
`policy_denied: this client is not permitted to make this call` (the reason stays server-side). This holds
for the gate in front of every tools/call and for the dataset scope of `forget(id)`, which is checked after
the id resolves (C-MCP-7). With PROXY_SHARED_SECRET set, a tools/call whose `X-Proxy-Secret` is missing or
wrong is `isError: true` with text exactly `request did not come through the auth proxy`, and stderr gets
`AUDIT proxy_secret_rejected`. A failure inside a tool body is `isError: true` with text
`Error executing tool <name>: <message>`. An unknown tool is `isError: true`, `Unknown tool: <name>`. The
messages after the prefix for QueryError and not-found cases are recorded in the golden and are part of
the contract.

## Python reference

- `memory-mcp/identity.py:90-127 (secret check inside parse_identity)`
- `memory-mcp/identity.py:205-207 (POLICY_DENIED_MESSAGE)`
- `memory-mcp/policy_mcp.py:51-58 (gate raises before the tool)`
- `memory-mcp/es_backend.py:157,208-216,1250 (QueryError texts)`
- `memory-mcp/es_backend.py:1039-1044 (forget-by-id dataset scope)`, `memory-mcp/server.py:290-302`
- `hooks/mirror-file-memory.rb:860 (hook matches the prefix)`

## Test

case `error_prefixes`.

## Known defects

The Python server raises the `forget(id)` dataset-scope refusal inside the tool body, so FastMCP wraps it
and the text is `Error executing tool forget: policy_denied: this client is not permitted to make this
call`. The mirror hook's `policy_denied:` prefix test does not match it. The Rust implementation does not
reproduce this: it returns exactly `policy_denied: this client is not permitted to make this call`.
https://github.com/shin1ohno/ai-memory/issues/48
