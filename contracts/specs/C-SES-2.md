# C-SES-2: Session gate

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

PROXY_SHARED_SECRET unset: every request 403 `gate_unconfigured`. Secret missing or wrong: 401
`unauthenticated`. A raw path containing `%2f`, `%5c`, `%2e` (any case) or a `.`/`..` segment: 403
`forbidden`. These run in that order, so a bad path with a bad secret is 401. The route and scope checks
of C-SES-1 come next.

Only after the whole gate has passed: until both session indices exist with the expected `_meta.schema`,
every route except `GET /status` answers 503 `index_unavailable`; `GET /status` answers 200 with
`ready:false` and an `error`. A caller that fails the gate gets the gate's 401/403 whether or not the
indices are ready.

`GET /status` lists `sources` `["claude", "codex", "agy"]` and `source_formats` `{"agy": ["agy-text/1"]}`.

## Python reference

- `memory-mcp/sessions_app.py:1556-1584 (gate)`
- `memory-mcp/sessions_app.py:1600-1617 (readiness check after the gate)`
- `memory-mcp/sessions_app.py:1500-1525 (status)`
- `memory-mcp/identity.py:570-573`

## Test

case `gate`.

## Notes

The `error` text of a not-ready status is the implementation's diagnostic; only its presence is compared.
