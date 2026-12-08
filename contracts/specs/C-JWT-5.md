# C-JWT-5: JWKS fetching

Plan section 2.3. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **partial**.

## Contract

Keys are cached for 300 s; concurrent requests share one fetch. After the TTL a refresh starts in the
background and requests that have cached keys go on with them (stale-while-revalidate); a request with no
cached keys waits for the fetch. A forced refresh (C-JWT-3) waits for the shared fetch even with cached
keys. A fetch fails on a connection error, a timeout (10 s total), any status other than 200 (a redirect is
not followed, so a 3xx is a failure), or a body that is not a JSON object with a `keys` list. A failed fetch
keeps the old keys, which stay in use past the TTL, and no new fetch starts for 30 s. An empty but valid
JWKS is authoritative: it replaces the keys, so every token is refused, and is rechecked after 30 s.

## Python reference

- `auth-proxy/proxy.py:134-251`

## Test

case `jwks_cache`: 50 concurrent requests, JWKS failing, redirect.

## Notes

The 300 s TTL itself is not waited out in the suite.
