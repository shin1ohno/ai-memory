# C-HTTP-10: No query strings in logs

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

Neither the proxy nor the server writes request query strings to stdout or stderr. The proxy logs method
and path; uvicorn runs with `--no-access-log`. This holds on every path, including upstream failures
(C-HTTP-6).

## Python reference

- `auth-proxy/proxy.py:395,645 (path only, access_log=None)`
- `auth-proxy/proxy.py:560-561 (upstream failure log, see Known defects)`
- `systemd/memory-mcp-v2.service:44-48`

## Test

case `no_query_logging` (sentinel in the query, positive control on the path). The case does not exercise
the upstream-failure log.

## Known defects

When the upstream request fails, the Python proxy logs `Upstream request failed: <exception>`. For a
connect timeout the aiohttp exception text contains the full upstream URL, `UPSTREAM_URL + path_qs`, so the
query reaches stderr. The Rust implementation does not reproduce this: it never logs the query, on this
path or any other. https://github.com/shin1ohno/ai-memory/issues/47
