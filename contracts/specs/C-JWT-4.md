# C-JWT-4: Grant classification and audience matrix

Plan section 2.3. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

`grant = client_credentials` when `sub == client_id`, else `authorization_code`; an absent `sub` or
`client_id` counts as the empty string, so a token with neither is client_credentials. With
MEMORY_AUDIENCES set:

- client_credentials needs `aud` to intersect MEMORY_AUDIENCES and `client_id` to be in
  ALLOWED_CLIENT_IDS, else 403 `forbidden_audience`. `aud` is a string (one audience) or a list of strings;
  absent, `null` or `[]` means no audience. A token with neither `sub` nor `client_id` is refused here,
  since the empty string is never in ALLOWED_CLIENT_IDS.
- authorization_code needs `sub` in ALLOWED_SUBS, else 403 `forbidden_subject`. `aud` is not checked for
  this grant: any value, or none, passes.

With MEMORY_AUDIENCES empty nothing is enforced but the grant is still computed and forwarded (C-HTTP-7).
The deployed unit sets MEMORY_AUDIENCES to `https://mcp.ohno.be/memory/mcp`, `https://mcp.ohno.be/memory`
and `memory`.

## Python reference

- `auth-proxy/proxy.py:452-488`
- `systemd/memory-v2-proxy.service:27,37,42`

## Test

case `grant_matrix`.

## Known defects

With MEMORY_AUDIENCES set, the Python proxy normalises `aud` before it looks at the grant. An `aud` that is
neither a string nor a list of strings is not refused cleanly: a non-zero number raises TypeError and a list holding
an object or a list raises TypeError, both answered 500 for either grant; an object is read as its keys.
The Rust implementation does not reproduce this: such a token is treated as one that fails verification: 401 `invalid_token`
with the same body and `WWW-Authenticate` as in C-HTTP-4.
https://github.com/shin1ohno/ai-memory/issues/50
