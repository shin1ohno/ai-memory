# C-HTTP-7: Header rewriting

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

Inbound `X-Verified-*` (any suffix), `X-Proxy-Secret`, `X-Forwarded-Proto/-For/-Host`, `Forwarded` and the
set `Host`, `Authorization`, `Transfer-Encoding`, `Connection`, `Keep-Alive` are not forwarded (names
compared case-insensitively). Other hop-by-hop headers (`TE`, `Trailer`, `Upgrade`, `Proxy-Authorization`,
`Proxy-Connection`, headers named in `Connection`) are forwarded. When the proxy reads a body it also drops
the inbound `Content-Length` and lets its HTTP client set its own. A header that appears more than once is
forwarded once, with its last value.

The proxy sets `X-Verified-Sub`, `X-Verified-Client-Id`, `X-Verified-Grant` from the verified token (an
absent claim becomes the empty string), `X-Proxy-Secret` when PROXY_SHARED_SECRET is set, `X-Forwarded-For`
to the peer address when the peer address is known, and `X-Forwarded-Proto` to `https` only when the
inbound value is `https` after strip and lower-casing (else its own scheme). Other headers pass through.

On the response, the upstream's headers lose the same five names (`Host`, `Authorization`,
`Transfer-Encoding`, `Connection`, `Keep-Alive`), a repeated header keeps only its last value, and the
CORS headers of C-HTTP-1 are added, replacing any CORS header the upstream sent.

## Python reference

- `auth-proxy/proxy.py:352-372 (HOP_BY_HOP, FORWARDING, forwarded_proto)`
- `auth-proxy/proxy.py:464-466 (grant and identity claims)`
- `auth-proxy/proxy.py:493-516 (request headers)`
- `auth-proxy/proxy.py:536 (Content-Length)`
- `auth-proxy/proxy.py:569-573 (response headers)`

## Test

case `header_rewrite`.

## Notes

Headers the proxy's own HTTP client adds (User-Agent, Accept, Accept-Encoding) are outside the contract and dropped from the golden.
