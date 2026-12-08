# C-HTTP-8: SSE streaming

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

An upstream response whose `Content-Type` contains `text/event-stream` is streamed chunk by chunk, not
buffered; when the client goes away the upstream response is closed.

## Python reference

- `auth-proxy/proxy.py:577-594`
- `home-monitor:scripts/mcp-proxy.conf.tftpl:221-235@c1163ab (nginx side: location /memory/, proxy_buffering off at 229)`

## Test

case `sse_stream`: three events 0.3 s apart arrive with gaps of at least 0.2 s; after a client disconnect the fake upstream observes its stream closing.
