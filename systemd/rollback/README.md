# L1 Rollback Drop-ins (`systemd/rollback/`)

Runtime drop-ins deployed to `/opt/es-memory/rollback/` on CT 119 alongside
`bin/rollback-l1` (`/opt/es-memory/rollback/l1`) and `bin/verify-sessions`
(`/opt/es-memory/rollback/verify-sessions`) for W3 to W5 cutover rollback.

## Files

- `memory-v2-proxy.l1.conf` (`[P]`): overrides `UPSTREAM_URL` and
  `UPSTREAM_SESSIONS_URL` back to `http://127.0.0.1:8010/memory`.
- `memory-session-maint.py.conf` (`[M]`): clears `ExecStart=` and restores the
  Python venv `sessions_maint.py run` command for `Type=oneshot`.

## Stage Actions (`bin/rollback-l1 <stage>`)

| Stage | Action summary |
|---|---|
| `S0` | Stop `memory-v2-proxy`; start `memory-v2-proxy-py`. |
| `S1`, `S1T` | Stop shadow/canary units (`memory-v2-proxy-rs`, `memory-mcp-rs`, `memory-mcp-canary-rs`, `memory-mcp-canary-py`). Leaves production `memory-v2-proxy` untouched (run `S0` explicitly if the proxy itself is at fault). |
| `S2R` | Install `[P]`, `daemon-reload`, restart `memory-v2-proxy`, stop `memory-mcp-rs`. |
| `S2`, `S3` | Stop maint timer, install `[P]` and `[M]`, `daemon-reload`, restart `memory-v2-proxy`, stop `memory-mcp-rs`, restart maint timer. |
| `S4` | Stop maint timer, install `[P]` and `[M]`, `daemon-reload`, stop `memory-mcp-v2`, start `memory-mcp-v2-py`, wait for `:8010`, restart `memory-v2-proxy`, stop `memory-mcp-rs`, restart maint timer. |
| `S5` | Stop maint timer, install `[M]`, `daemon-reload`, stop `memory-mcp-v2`, start `memory-mcp-v2-py`, wait for `:8010`, restart maint timer. |

## Reboot Persistence (Important)

L1 rollback is **NOT reboot-persistent**:

- Drop-ins installed under `/run/systemd/system/*.service.d/l1.conf` live on
  tmpfs (`/run`) and disappear when CT 119 reboots.
- `systemctl stop` does not disable units, so a reboot before L2 reverts CT 119
  to the pre-L1 Rust configuration (including starting `memory-mcp-rs` and
  firing `memory-session-maint.timer` via `OnBootSec=10min`).
- Always complete **L2 rollback** (reverting setup pins and removing `/run`
  drop-ins) on the **same day** as L1.
- If CT 119 reboots before L2 finishes (detectable via `uptime -s` and
  `verify-sessions check-hold`), stop any in-progress recovery steps, re-run
  `bin/rollback-l1 <stage>`, re-verify `/health`, `--check`, `ccs status`, and
  re-acquire `session-recovery-hold` before continuing.

## In-Flight Maintenance Safety

`bin/rollback-l1` stops only `memory-session-maint.timer` and **never kills an
in-flight `memory-session-maint.service` run**, so an active remask cannot be
interrupted between rewriting an archive object and updating the ES sha256.
If `bin/rollback-l1` fails mid-way (including inside helper functions), its
`ERR` trap (`set -eEuo pipefail`) restores `memory-session-maint.timer`.
