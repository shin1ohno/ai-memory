# C-MCP-7: CLIENT_POLICY

Plan section 2.1. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

Grammar `client=tool,tool@dataset|dataset;...`, no whitespace. Only `ingest` and `forget` may be granted
(DATASET_SCOPED_TOOLS); any other tool, a duplicate client, tool or dataset, a stray `;`, datasets without
tools, or a granted tool the server does not register makes the policy invalid. `client=` with no tools is
valid: the client is known and may call nothing.

- Unset = gate off (`AUDIT policy_unset ...` at startup).
- Set to the empty string = an empty policy: every client_credentials call denied
  (`POLICY (none): every client_credentials call is denied`).
- Set but invalid = every client_credentials call denied (`AUDIT policy_invalid reason=...`).

authorization_code is never gated. A client_credentials call is allowed only when the client is listed,
the tool granted, the arguments are an object or absent, `tags` is absent or `null`, any non-null `dataset` argument
is a granted string, and for ingest the dataset is granted and `document` is a string of at most 45,000
characters, counted as Unicode code points (Python `len`, Rust `chars().count()`). The checks see the raw
arguments before coercion (C-MCP-9). A restricted ingest is always synchronous (never a job_id). Missing or
unknown grant header = deny.

`forget(id)` from a restricted caller is also scoped: the target must be a knowledge chunk whose dataset
is granted, else the call is refused with the policy text (C-MCP-6).

## Python reference

- `memory-mcp/identity.py:168-299 (grammar, parser)`
- `memory-mcp/identity.py:318-354 (unknown tools, startup lines)`
- `memory-mcp/identity.py:375-437 (authorize_tool, allowed_datasets)`
- `memory-mcp/server.py:253-268 (restricted ingest is synchronous)`
- `memory-mcp/es_backend.py:1039-1044 (forget-by-id scope)`
- `systemd/memory-mcp-v2.service:41 (deployed value)`

## Test

case `client_policy`: 19-row table through HTTP, invalid and unscoped policies, unset policy.

## Notes

The plan asks to convert the 116 cases of memory-mcp/test_client_policy.py into a language-independent table. This suite carries a 19-row table that exercises every branch of authorize_tool over HTTP; converting all 116 rows is left for the freeze PR (report.md, remaining work).
