# C-HTTP-4: 401 and 403 bodies

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

The `Authorization` header must start with `Bearer ` (case-sensitive; `bearer x` counts as missing). Without
it: 401, JSON-RPC body `{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"unauthorized"}}`,
`WWW-Authenticate: Bearer resource_metadata="<RESOURCE_METADATA_URL>"`. A token that fails verification,
including an empty token after `Bearer `: 401, message `invalid_token`,
`WWW-Authenticate: Bearer error="invalid_token", resource_metadata="<RESOURCE_METADATA_URL>"`.
`RESOURCE_METADATA_URL` is the `RESOURCE_METADATA_URL` environment variable after stripping whitespace when
that is non-empty, else `OIDC_ISSUER + PATH_PREFIX + "/.well-known/oauth-protected-resource"`. It does not
follow `RESOURCE_ID` (C-HTTP-3): in production it is
`https://mcp.ohno.be/memory/.well-known/oauth-protected-resource` while `RESOURCE_ID` is
`https://mcp.ohno.be/memory/mcp`.

With MEMORY_AUDIENCES set, a client_credentials token without an allowed audience or client id: 403 code
-32003 `forbidden_audience`; an authorization_code token whose sub is not in ALLOWED_SUBS: 403 -32003
`forbidden_subject` (C-JWT-4). The 403 responses carry no `WWW-Authenticate`. Every 401 and 403 carries the
CORS headers of C-HTTP-1. Refused requests are not forwarded.

## Python reference

- `auth-proxy/proxy.py:324-350 (RESOURCE_METADATA_URL)`
- `auth-proxy/proxy.py:375-391 (JSON-RPC codes, jsonrpc_error)`
- `auth-proxy/proxy.py:423-489`

## Test

case `auth_errors`.
