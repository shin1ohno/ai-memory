# C-ES-5: Least-privilege start

Plan section 2.4. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

`PUT /<index>` counts as success when it answers 200/201, 400 with `resource_already_exists_exception`, or
403 while the index already exists (HEAD 200). `POST /_aliases` counts as success when it answers 2xx, or
403 while every one of memory-fact, memory-knowledge and memory-episode already carries `memory-all`
(GET /_alias). Otherwise startup retries 10 times 3 s apart, then the last error fails the server's
startup and the process exits non-zero (uvicorn exit code 3).

Missing session indices never stop the MCP server: tools/call works, session routes that pass the gate
(C-SES-2) are 503 `index_unavailable`, and `GET /status` from a caller that passes the gate is 200 with
`ready:false` and an `error`.

## Python reference

- `memory-mcp/es_backend.py:470-548`
- `memory-mcp/server.py:360-370`
- `memory-mcp/sessions_app.py:205-251,1500-1515,1556-1607`

## Test

case `least_privilege` (about 36 s).
