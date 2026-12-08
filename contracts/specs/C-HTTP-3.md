# C-HTTP-3: OAuth protected-resource metadata

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

A request to `/.well-known/oauth-protected-resource` with any method except `OPTIONS` answers 200 without
authentication with
`{"resource": RESOURCE_ID, "authorization_servers": [OIDC_ISSUER],
"scopes_supported": ["mcp:read","mcp:write","mcp:admin"], "bearer_methods_supported": ["header"]}`,
`Cache-Control: public, max-age=3600` and CORS. `RESOURCE_ID` is the `RESOURCE_ID` environment variable
after stripping whitespace when that is non-empty, else `OIDC_ISSUER + PATH_PREFIX` (`OIDC_ISSUER` when
PATH_PREFIX is empty). The deployed unit sets `RESOURCE_ID=https://mcp.ohno.be/memory/mcp`, so production
advertises the MCP endpoint, not `OIDC_ISSUER + PATH_PREFIX`.

Every other path that starts with `/.well-known/` answers 404 `{"error":"not_found"}` with CORS and is
not forwarded, including dot segments that would resolve elsewhere. The test is on the path with its
trailing slash: a bare `/.well-known` is not under it, so it goes through authentication and is
forwarded like any other path.

## Python reference

- `auth-proxy/proxy.py:324-350 (resolve_resource_urls, RESOURCE_ID, RESOURCE_METADATA_URL)`
- `auth-proxy/proxy.py:405-421`
- `systemd/memory-v2-proxy.service:21-22 (PATH_PREFIX, RESOURCE_ID)`

## Test

case `well_known`.

## Notes

Changed by #32 (612b1cb): the plan's text says other `.well-known` paths are passed through to the upstream. Since #32 they are 404 and never forwarded (forwarding was an authentication bypass). This spec follows 612b1cb.

Changed by #40 (0d44015): `RESOURCE_ID` became configurable. The suite does not set it, so its golden
records the fallback `OIDC_ISSUER + PATH_PREFIX`.
