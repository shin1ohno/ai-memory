# C-MCP-10: Session lifetime

Plan section 2.1. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **partial**.

## Contract

An unknown session id is 404. A session expires when it has had no request in flight and no open
standalone GET for `MCP_SESSION_IDLE_TIMEOUT` seconds (default 1800). While any request is in flight (an
open GET included) the countdown is suspended; it restarts from the full timeout when the last in-flight
request completes. So an open GET keeps the session alive and closing it starts the clock, and a
tools/call slower than the timeout completes and the session survives. DELETE ends the session (then
404). At most 10,000 sessions; opening one more is 503.

## Python reference

- `memory-mcp/server.py:83-85 (MCP_SESSION_IDLE_TIMEOUT)`
- `mcp 1.30.0 mcp/server/streamable_http_manager.py:42-45,287,303-309 (defaults 1800 s and 10,000; 404; 503)`
- `mcp 1.30.0 mcp/server/streamable_http.py:433-443 (countdown suspended while requests are in flight)`

## Test

case `session_lifetime` with the timeout shortened to 2 s: unknown id, (a)-(d), DELETE.

## Notes

Not exercised: the 10,000-session cap and its 503 (opening 10,000 sessions per run is too slow for the suite). The cap is not configurable through the environment in server.py, so a short test needs an env knob first.
