# C-OPS-4: External probe path

Plan section 2.6. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **outside run.py (accepted 2026-11-28)**.

## Contract

setup's mcp-probe succeeds against the deployed URL `/memory/mcp` (no trailing slash) in every phase. Its
flow is: a client_credentials token, `initialize` with protocol `2024-11-05` (opens a session),
`notifications/initialized` (202) and `tools/list` (200 with a result), both with the `Mcp-Session-Id`,
then a best-effort `DELETE` of the session. It sends no `tools/call` and no `recall`.

## Python reference

- `setup:cookbooks/mcp-probe/files/probe.py:55-66 (target path)@55b1f50b`
- `setup:cookbooks/mcp-probe/files/probe.py:276-289 (success rule per request)@55b1f50b`
- `setup:cookbooks/mcp-probe/files/probe.py:326-387 (payloads, Streamable HTTP flow)@55b1f50b`

## Test

Outside run.py, by owner decision on 2026-11-28. Alternative verification: at each cutover phase, run
setup's mcp-probe (`setup:cookbooks/mcp-probe/files/probe.py`) against the deployed URL — token,
`initialize` with `2024-11-05`, `notifications/initialized`, `tools/list` — and require
`mcp_probe_e2e_success 1`. The deployed URL, its TLS and its issuer exist only in production. The protocol
steps the probe takes are covered locally by C-MCP-2 (version negotiation) and C-MCP-1 (`tools/list`).
