# C-JWT-3: Rotation

Plan section 2.3. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **covered**.

## Contract

A signature mismatch forces one JWKS refetch and one more verification with the key picked from the new
set. When a fetch is already in flight the request waits for it instead of starting another. No refetch
starts while a 30-second window is open: the window after a failed fetch or an empty JWKS (C-JWT-5), and
the window opened when the second verification fails again with a signature mismatch. That second window
is set only when none is open; further mismatches inside it do not extend it.

## Python reference

- `auth-proxy/proxy.py:232-251 (_ensure_keys)`
- `auth-proxy/proxy.py:281-294`

## Test

case `rotation` (fetch counts).
