# C-JWT-2: Key selection

Plan section 2.3. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

The JWKS is read into an ordered map from `kid` to key. An entry is kept only when it is an object with
`kty` `RSA`, its `kid` (default `default` when absent) is a string, and the key parses; every other entry
is skipped. A repeated `kid` (including an explicit `default` and a kid-less entry) replaces the earlier
key but keeps the earlier position.

The key is the entry whose `kid` equals the token header's `kid`. When the header has no `kid`, an empty
`kid`, a `kid` not in the map, or cannot be parsed, the first kept entry is used. With no kept entry the
token is refused (401 `invalid_token`).

## Python reference

- `auth-proxy/proxy.py:199-210`
- `auth-proxy/proxy.py:259-268`
- `auth-proxy/proxy.py:276-279 (no key)`

## Test

case `kid_selection`.
