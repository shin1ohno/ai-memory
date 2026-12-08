# C-OPS-3: Audit lines

Plan section 2.6. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

stderr carries these lines:

- `AUDIT deny tool=<t> client=<c> dataset=<d>` (client-controlled values sanitised to one token: `-` when
  empty, `<type>` for a non-string, characters outside `[A-Za-z0-9._@:/-]` replaced by `?`, cut at 64
  characters with `...`);
- `AUDIT policy_invalid reason=... client_credentials=deny-all`, `AUDIT policy_unset ...`,
  `POLICY <client> -> <tools> @ <datasets>` and, for an empty CLIENT_POLICY,
  `POLICY (none): every client_credentials call is denied`;
- `AUDIT supersede id=<id> by=<agent> grant=<grant>`, whose values are written as they are, not
  sanitised;
- `AUDIT proxy_secret_rejected` when a request's `X-Proxy-Secret` is missing or wrong;
- `AUDIT sessions_deny route=<path> client=<client_id> grant=<grant>` (sanitised like AUDIT deny) when
  the sessions gate refuses a scope;
- the `SESSIONS scope-rule ...` lines, or `SESSIONS scope-policy deny-all reason=...` or
  `SESSIONS scope-policy (no rules): deny-all` (C-SES-7).

## Python reference

- `memory-mcp/identity.py:105,161-165,328-342,440-459,558-567`
- `memory-mcp/sessions_app.py:1580-1582`

## Test

case `audit_lines`.
