# C-SES-1: Session routes and scopes

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

`/memory/sessions/v1` has exactly ten routes, each needing one scope: `POST /ingest`, `POST /blob`,
`POST /state` (sessions:ingest); `POST /search`, `GET /preview`, `GET /archive`,
`GET /archive/tool-results`, `GET /status` (sessions:read); `DELETE /session`, `DELETE /purged`
(sessions:purge). Any other method/path is 403 `forbidden`, as is a route whose scope the caller lacks.

The gate checks in this order and answers with the first failure: PROXY_SHARED_SECRET unset (403
`gate_unconfigured`), secret missing or wrong (401 `unauthenticated`), an encoded separator or dot segment
in the raw path (403 `forbidden`, C-SES-2), method/path not in the table (403 `forbidden`), scope not
granted by SESSION_SCOPE_POLICY (403 `forbidden`, with an
`AUDIT sessions_deny route=<path> client=<client_id> grant=<grant>` line on stderr, C-OPS-3).

## Python reference

- `memory-mcp/sessions_app.py:91-102 (ROUTES)`
- `memory-mcp/sessions_app.py:1556-1584 (gate)`
- `memory-mcp/server.py:385 (mount)`

## Test

case `route_scopes`: 12 method/paths x 3 identities.
