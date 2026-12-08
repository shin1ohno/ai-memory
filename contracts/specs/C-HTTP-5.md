# C-HTTP-5: Body limits

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

After authentication the body is limited while it is read (Content-Length or received bytes, chunked
included, read in 64 KiB chunks): 8 MiB when the raw path without its query starts with `/sessions/v1/` and
contains no `%` and no `.`/`..` segment, 1 MiB otherwise. A declared Content-Length over the limit is
refused before reading; otherwise the body is refused as soon as the bytes received exceed the limit. Over
the limit: 413 `{"error":"too_large"}` with CORS. The limit applies only to a request that can carry a
body.

Checks that come first win: without a valid token the answer is 401 (C-HTTP-4), a 403 from the identity
matrix (C-JWT-4) comes next, and the Content-Encoding check (C-HTTP-6) runs before the body is read, so an
oversized body labelled `Content-Encoding: gzip` gets 415, not 413.

## Python reference

- `auth-proxy/proxy.py:92-128`
- `auth-proxy/proxy.py:523-536`

## Test

case `body_limits` (11 probes + unauthenticated).
