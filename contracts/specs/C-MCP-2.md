# C-MCP-2: Stateful Streamable HTTP

Plan section 2.1. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

`POST /memory/mcp` speaks MCP Streamable HTTP in stateful mode. `initialize` answers 200 with an
`Mcp-Session-Id` header; the client then sends `notifications/initialized` (202) and every later request
carries the id. A request without the id opens a new session, where only `initialize` succeeds: any other
request is refused with 400 (`Bad Request: Missing session ID`). Four protocol versions are accepted and
echoed in `result.protocolVersion`: 2024-11-05 (setup's mcp-probe), 2025-03-26, 2025-06-18 (the mirror
hook) and 2025-11-25. Any other requested version is not refused: the answer carries the latest,
2025-11-25.

## Python reference

- `memory-mcp/server.py:10-12 (why stateful)`
- `memory-mcp/server.py:83-85 (PolicyFastMCP, idle timeout)`
- `memory-mcp/server.py:386 (mount at /memory, route /mcp)`
- `mcp 1.30.0 mcp/shared/version.py:3, mcp/server/session.py:175-186 (versions)`
- `mcp 1.30.0 mcp/server/streamable_http_manager.py:296-307, mcp/server/streamable_http.py:878-890 (no session id)`
- `hooks/mirror-file-memory.rb:413,433-434 (protocol 2025-06-18, requires mcp-session-id)`
- `setup:cookbooks/mcp-probe/files/probe.py:331 (protocol 2024-11-05)`

## Test

case `initialize_versions`; golden `contracts/golden/C-MCP-2/`.

## Notes

Pending M5/M6: if the claude.ai connector is observed asking for a session-less version, a session-less path is added here before the freeze (plan 4.1).
