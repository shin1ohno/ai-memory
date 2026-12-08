# C-HTTP-6: Content-Encoding and upstream failure

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

A request `Content-Encoding` that is empty or `identity` after strip and lower-casing is accepted; any other
value answers 415 `{"error":"unsupported_content_encoding"}` with CORS, whether or not the request has a
body. The check runs on every path that is forwarded, after authentication and the identity matrix and
before the body is read. `OPTIONS`, `/health` and `/.well-known/` paths (C-HTTP-1 to C-HTTP-3) are
answered before it, and an unauthenticated request gets its 401 first.

Any failure of the upstream request before its response headers arrive answers 502 with CORS and the
JSON-RPC body `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"upstream_error"}}`. This
includes a refused connection, a connect timeout of 10 s and a total timeout of 300 s.

## Python reference

- `auth-proxy/proxy.py:517-526`
- `auth-proxy/proxy.py:547-567`

## Test

case `content_encoding`.

## Notes

Observed, not compared: with `Content-Encoding: br` the Python proxy answers 400 from aiohttp before the handler runs (no Brotli wheel installed), so the rule above never sees it. A new implementation answers 415 as the rule says.
