# C-HTTP-2: Health

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

A request to `/health` with any method except `OPTIONS` (which C-HTTP-1 answers first) answers 200
`{"status":"ok"}` with the CORS headers, without authentication. The method is not checked: `POST /health`
gets the same 200.

## Python reference

- `auth-proxy/proxy.py:401-403`

## Test

case `health`.
