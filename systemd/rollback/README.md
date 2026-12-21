# L1 Rollback Drop-ins (`systemd/rollback/`)

Runtime drop-ins deployed to `/opt/es-memory/rollback/` on CT 119 alongside
`bin/rollback-l1` (`/opt/es-memory/rollback/l1`) and `bin/verify-sessions`
(`/opt/es-memory/rollback/verify-sessions`) for W3 to W5 cutover rollback.

## Files

- `memory-v2-proxy.l1.conf` (`[P]`): resets `Wants=` to `network-online.target`
  (removing `Wants=memory-mcp-v2.service` so proxy restarts do not pull in the
  conflicting production unit) and overrides `UPSTREAM_URL` and
  `UPSTREAM_SESSIONS_URL` back to `http://127.0.0.1:8010/memory`.
- `memory-v2-proxy-wants.l1.conf`: resets `Wants=` to `network-online.target`
  for `memory-v2-proxy-py` (S0) and `memory-v2-proxy` (S5) where upstream env
  does not need overriding.
- `memory-session-maint.py.conf` (`[M]`): clears `ExecStart=` and restores the
  Python venv `sessions_maint.py run` command for `Type=oneshot`.
- `canary.env.example`: template for `/opt/es-memory/canary.env` (mode 0600),
  required by `memory-mcp-canary-py.service` and `memory-mcp-canary-rs.service`.
- `embedding-v4.env.example`: the keys `/opt/es-memory/embedding-v4.env` must
  hold for `memory-mcp-v2-py.service`, which requires that file; its
  `ExecStartPre` (`verify-sessions check-v4-env`) refuses any other embedding
  model or index. setup's `lxc-es-memory` cookbook writes the real file
  (`embedding_v4 = true`); setting `embedding_v4 = false` deletes it and the
  standby unit then cannot start.

## Deployment

Install these files on CT 119 before any cutover stage that can need L1:

| Source | Destination |
|---|---|
| `bin/rollback-l1` | `/opt/es-memory/rollback/l1` |
| `bin/verify-sessions` | `/opt/es-memory/rollback/verify-sessions` |
| `systemd/rollback/memory-v2-proxy.l1.conf` | `/opt/es-memory/rollback/memory-v2-proxy.l1.conf` |
| `systemd/rollback/memory-v2-proxy-wants.l1.conf` | `/opt/es-memory/rollback/memory-v2-proxy-wants.l1.conf` |
| `systemd/rollback/memory-session-maint.py.conf` | `/opt/es-memory/rollback/memory-session-maint.py.conf` |
| `systemd/rollback/embedding-v4.env.example` | none: compare with `/opt/es-memory/embedding-v4.env`, which the cookbook writes |
| `systemd/rollback/canary.env.example` | `/opt/es-memory/canary.env` (S1T only, fresh secret) |

`bin/rollback-l1` checks that every drop-in source its stage installs exists
next to it (`/opt/es-memory/rollback/`) and stops with an error naming the
missing file before it stops or changes any unit.

## Stage Actions (`bin/rollback-l1 <stage>`)

| Stage | Action summary |
|---|---|
| `S0` | Verify `memory-v2-proxy-py` is loaded, install `Wants=` reset drop-in, `daemon-reload`, replace `memory-v2-proxy` with `memory-v2-proxy-py`, verify via `verify-sessions check-hold --no-hold-lock --proxy-unit memory-v2-proxy-py`. |
| `S1`, `S1T` | Stop shadow and canary units (`memory-v2-proxy-rs`, `memory-mcp-rs`, `memory-mcp-canary-rs`, `memory-mcp-canary-py`). Leaves production `memory-v2-proxy` untouched (run `S0` explicitly if the proxy itself is at fault). |
| `S2R` | Install `[P]`, `daemon-reload`, restart `memory-v2-proxy`, stop `memory-mcp-rs`. |
| `S2`, `S3` | Record and stop maint timer if active, install `[P]` and `[M]`, `daemon-reload`, restart `memory-v2-proxy`, stop `memory-mcp-rs`, restore maint timer if previously active. |
| `S4` | Verify `memory-mcp-v2-py` is loaded, record and stop maint timer if active, install `[P]` and `[M]`, `daemon-reload`, replace `memory-mcp-v2` with `memory-mcp-v2-py` and wait for HTTP readiness on `:8010`, restart `memory-v2-proxy`, stop `memory-mcp-rs`, verify via `verify-sessions check-hold --no-hold-lock`, then restore maint timer if previously active. |
| `S5` | Verify `memory-mcp-v2-py` is loaded, record and stop maint timer if active, install `Wants=` reset drop-in and `[M]`, `daemon-reload`, replace `memory-mcp-v2` with `memory-mcp-v2-py` and wait for HTTP readiness on `:8010`, verify via `verify-sessions check-hold --no-hold-lock`, then restore maint timer if previously active. |

Every stage first checks that its drop-in sources exist. When a replacement
(`S0`, `S4`, `S5`) fails to start or, in `S4`/`S5`, does not answer on `:8010`
within 30 seconds, the script stops the standby, starts the production unit
again, prints `recovery: restarted <unit>` or `recovery FAILED <unit>` after
that attempt, and exits non-zero either way. If `check-hold` fails, the script
exits non-zero and its trap restores `memory-session-maint.timer` if it was
active.

## Never Enable Standby or Canary Units

Never run `systemctl enable` on standby or canary units (`memory-mcp-v2-py.service`,
`memory-v2-proxy-py.service`, `memory-mcp-canary-py.service`,
`memory-mcp-canary-rs.service`). `bin/rollback-l1` starts only the standby units
(`memory-v2-proxy-py` in `S0`, `memory-mcp-v2-py` in `S4` and `S5`); it never
starts a canary unit, and in `S1`/`S1T` it only stops them. The canary units are
started by hand during S1T testing only. `memory-mcp-v2-py.service`,
`memory-v2-proxy-py.service` and `memory-mcp-canary-py.service` omit `[Install]`
to prevent accidental enabling.

## Canary Write Journal Scope

The Python canary (`memory-mcp-canary-py.service`) does not write
`SESSION_WRITE_JOURNAL`. Only the Rust server writes `session-writes.jsonl`,
and `memory-mcp-canary-rs.service` isolates its writes to
`/var/lib/ai-memory/canary/session-writes.jsonl`.

## Reboot Persistence

L1 rollback is not reboot-persistent:

- Drop-ins installed under `/run/systemd/system/*.service.d/` live on tmpfs
  (`/run`) and disappear when CT 119 reboots.
- `systemctl stop` does not disable units, so a reboot before L2 reverts CT 119
  to the pre-L1 Rust configuration (including starting `memory-mcp-rs` and
  firing `memory-session-maint.timer` via `OnBootSec=10min`).
- Complete L2 rollback (reverting setup pins and removing `/run` drop-ins) on
  the same day as L1.
- If CT 119 reboots before L2 finishes (detectable via `uptime -s` and
  `verify-sessions check-hold`), stop in-progress recovery steps, re-run
  `bin/rollback-l1 <stage>`, re-verify `/health`, `--check`, and `ccs status`,
  and re-acquire `session-recovery-hold` before continuing.

## In-Flight Maintenance Safety

`bin/rollback-l1` stops only `memory-session-maint.timer` (when it was active)
and never kills an in-flight `memory-session-maint.service` run, so an active
remask cannot be interrupted between rewriting an archive object and updating
the ES sha256. If `bin/rollback-l1` fails or receives `INT`, `TERM`, or `HUP`,
its trap (`set -eEuo pipefail`) restores `memory-session-maint.timer` if it was
active before the rollback started.
