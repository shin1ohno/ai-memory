#!/usr/bin/env python3
"""Tests for S-ROLLBACK-W5 (bin/rollback-l1, bin/verify-sessions, canary/standby units) using fakes only."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO = Path(__file__).resolve().parent.parent
ROLLBACK_L1 = REPO / "bin/rollback-l1"
VERIFY_SESSIONS = REPO / "bin/verify-sessions"
CANARY_PY_UNIT = REPO / "systemd/memory-mcp-canary-py.service"
V2_PY_UNIT = REPO / "systemd/memory-mcp-v2-py.service"
PROXY_PY_UNIT = REPO / "systemd/memory-v2-proxy-py.service"
EMBEDDING_V4_EXAMPLE = REPO / "systemd/rollback/embedding-v4.env.example"
ROLLBACK_README = REPO / "systemd/rollback/README.md"
CANARY_ENV_EXAMPLE = REPO / "systemd/rollback/canary.env.example"
REPO_REDACT = REPO / "memory-mcp/session_redact.py"

loader = importlib.machinery.SourceFileLoader("verify_sessions", str(VERIFY_SESSIONS))
spec = importlib.util.spec_from_loader("verify_sessions", loader)
vs = importlib.util.module_from_spec(spec)
loader.exec_module(vs)


def _parse_systemd_env_file(path: Path) -> dict[str, str]:
    """Minimal systemd EnvironmentFile parser for test simulations."""
    out: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        out[k] = v
    return out


def _parse_unit_directives(unit_path: Path) -> tuple[list[tuple[str, str]], list[tuple[bool, str]], list[str]]:
    """Return (Environment pairs, [(optional, path)] EnvironmentFiles, ExecStartPre lines)."""
    envs: list[tuple[str, str]] = []
    env_files: list[tuple[bool, str]] = []
    exec_start_pre: list[str] = []
    in_service = False
    for raw in unit_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_service = line == "[Service]"
            continue
        if not in_service or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key == "Environment":
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            if "=" in val:
                ek, ev = val.split("=", 1)
                envs.append((ek, ev))
        elif key == "EnvironmentFile":
            optional = val.startswith("-")
            fpath = val[1:] if optional else val
            env_files.append((optional, fpath))
        elif key == "ExecStartPre":
            exec_start_pre.append(val)
    return envs, env_files, exec_start_pre


def _simulate_systemd_env(unit_path: Path, file_map: dict[str, Path]) -> dict[str, str]:
    """Simulate systemd.exec(5) precedence: Environment= FIRST, then EnvironmentFile= in order."""
    envs, env_files, _ = _parse_unit_directives(unit_path)
    merged: dict[str, str] = {}
    for k, v in envs:
        merged[k] = v
    for optional, fpath in env_files:
        real = file_map.get(fpath)
        if real is None or not real.exists():
            if optional:
                continue
            raise FileNotFoundError(f"Required EnvironmentFile missing: {fpath}")
        merged.update(_parse_systemd_env_file(real))
    return merged


def _make_fake_systemctl(
    tmp: Path,
    log_file: Path,
    *,
    not_found_units: set[str] | None = None,
    fail_stop_units: set[str] | None = None,
    fail_start_units: set[str] | None = None,
    fail_restart_units: set[str] | None = None,
    fail_show: bool = False,
    timer_active: bool = True,
    echo_stderr: bool = False,
) -> Path:
    not_found = " ".join(sorted(not_found_units or set()))
    fail_stop = " ".join(sorted(fail_stop_units or set()))
    fail_start = " ".join(sorted(fail_start_units or set()))
    fail_restart = " ".join(sorted(fail_restart_units or set()))
    stub = tmp / "systemctl"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f"echo \"$*\" >> {json.dumps(str(log_file))}\n"
        + ('echo "systemctl $*" >&2\n' if echo_stderr else "")
        + "cmd=${1:-}\n"
        'if [ "$cmd" = "is-active" ]; then\n'
        '  unit="${@: -1}"\n'
        '  if [ "$unit" = "memory-session-maint.timer" ]; then\n'
        f"    if [ {1 if timer_active else 0} -eq 1 ]; then\n"
        '      [ "$2" = "--quiet" ] || echo "active"\n'
        "      exit 0\n"
        "    else\n"
        '      [ "$2" = "--quiet" ] || echo "inactive"\n'
        "      exit 3\n"
        "    fi\n"
        "  fi\n"
        '  [ "$2" = "--quiet" ] || echo "active"\n'
        "  exit 0\n"
        "fi\n"
        'if [ "$cmd" = "show" ]; then\n'
        f"  if [ {1 if fail_show else 0} -eq 1 ]; then echo 'Failed to connect to bus' >&2; exit 1; fi\n"
        '  unit="${@: -1}"\n'
        f"  for u in {not_found}; do\n"
        '    if [ "$unit" = "$u" ]; then echo "not-found"; exit 0; fi\n'
        "  done\n"
        '  echo "loaded"\n'
        "  exit 0\n"
        "fi\n"
        'if [ "$cmd" = "start" ]; then\n'
        '  for unit in "${@:2}"; do\n'
        f"    for u in {fail_start}; do\n"
        '      if [ "$unit" = "$u" ]; then echo "start failed: $unit" >&2; exit 1; fi\n'
        "    done\n"
        "  done\n"
        "  exit 0\n"
        "fi\n"
        'if [ "$cmd" = "stop" ]; then\n'
        '  for unit in "${@:2}"; do\n'
        f"    for u in {fail_stop}; do\n"
        '      if [ "$unit" = "$u" ]; then echo "stop failed: $unit" >&2; exit 1; fi\n'
        "    done\n"
        f"    for u in {not_found}; do\n"
        '      if [ "$unit" = "$u" ]; then echo "Unit $unit not loaded." >&2; exit 5; fi\n'
        "    done\n"
        "  done\n"
        "  exit 0\n"
        "fi\n"
        'if [ "$cmd" = "restart" ]; then\n'
        '  for unit in "${@:2}"; do\n'
        f"    for u in {fail_restart}; do\n"
        '      if [ "$unit" = "$u" ]; then echo "restart failed: $unit" >&2; exit 1; fi\n'
        "    done\n"
        "  done\n"
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return stub


def _make_passing_verify_stub(tmp: Path, log_file: Path | None = None, *, exit_code: int = 0) -> Path:
    stub = tmp / "verify-sessions-stub"
    log_line = f'echo "VERIFY $*" >> {json.dumps(str(log_file))}\n' if log_file else ""
    ok = "true" if exit_code == 0 else "false"
    stub.write_text(
        f"#!/usr/bin/env bash\n{log_line}echo '{{\"ok\": {ok}}}'\nexit {exit_code}\n", encoding="utf-8"
    )
    stub.chmod(0o755)
    return stub


def _setup_rollback_env(
    tmp: Path,
    stub: Path,
    *,
    include_dropins: bool = True,
    verify_stub: Path | None = None,
) -> tuple[dict[str, str], Path]:
    rb_dir = tmp / "rollback"
    rb_dir.mkdir(exist_ok=True)
    if include_dropins:
        for name in (
            "memory-v2-proxy.l1.conf",
            "memory-v2-proxy-wants.l1.conf",
            "memory-session-maint.py.conf",
        ):
            src = REPO / "systemd/rollback" / name
            if src.exists():
                (rb_dir / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    run_sd = tmp / "run-systemd"
    v_bin = verify_stub or _make_passing_verify_stub(tmp)
    env = os.environ.copy()
    env.update(
        ROLLBACK_L1_TEST="1",
        ROLLBACK_DIR=str(rb_dir),
        RUN_SYSTEMD_DIR=str(run_sd),
        SYSTEMCTL=str(stub),
        VERIFY_SESSIONS=str(v_bin),
        SKIP_WAIT_8010="1",
    )
    return env, run_sd


def _make_check_hold_harness(tmp: Path, *, proxy_unit: str = "memory-v2-proxy") -> dict:
    """Create a complete fake /proc + systemctl + lslocks + ss harness for check-hold tests."""
    proc_root = tmp / "proc"
    hold_pid = 1001
    child_pid = 1002
    proxy_pid = 2001
    server_pid = 3001
    real_py = tmp / "usr-bin-python3"
    real_py.write_text("#!/bin/sh\n", encoding="utf-8")
    venv_py = tmp / "venv-python"
    venv_py.symlink_to(real_py)
    rust_bin = tmp / "ai-memory-server"
    rust_bin.write_text("#!/bin/sh\n", encoding="utf-8")

    (proc_root / str(child_pid)).mkdir(parents=True)
    child_stat = proc_root / str(child_pid) / "stat"
    child_stat.write_text(f"{child_pid} (sleep) S {hold_pid} 1 1\n", encoding="utf-8")

    (proc_root / str(proxy_pid)).mkdir(parents=True)
    proxy_env_file = proc_root / str(proxy_pid) / "environ"
    proxy_env_file.write_bytes(
        b"UPSTREAM_URL=http://127.0.0.1:8010/memory\0UPSTREAM_SESSIONS_URL=http://127.0.0.1:8010/memory\0"
    )

    (proc_root / str(server_pid)).mkdir(parents=True)
    server_exe = proc_root / str(server_pid) / "exe"
    server_exe.symlink_to(real_py)
    server_cgroup = proc_root / str(server_pid) / "cgroup"
    server_cgroup.write_text("0::/system.slice/memory-mcp-v2.service\n", encoding="utf-8")

    pid_file = tmp / "hold.pid"
    pid_file.write_text(f"{child_pid}\n", encoding="utf-8")
    maint_lock = "/run/lock/memory-session-maint.lock"
    state_cfg = tmp / "fake_state.json"

    def write_state(**overrides):
        cfg = {
            "hold_main_pid": str(hold_pid),
            "proxy_main_pid": str(proxy_pid),
            "proxy_unit": proxy_unit,
            "maint_exec": (
                "{ path=/opt/es-memory/venv/bin/python ; "
                "argv[]=/opt/es-memory/venv/bin/python /opt/es-memory/app-v2/sessions_maint.py run ; "
                "ignore_errors=no }"
            ),
            "server_exec": (
                "{ path=/opt/es-memory/venv/bin/uvicorn ; "
                "argv[]=/opt/es-memory/venv/bin/uvicorn server:app --host 127.0.0.1 --port 8010 ; "
                "ignore_errors=no }"
            ),
            "maint_active": "inactive",
            "lslocks": {
                "locks": [
                    {
                        "pid": hold_pid,
                        "type": "FLOCK",
                        "mode": "WRITE",
                        "blocker": None,
                        "path": maint_lock,
                    }
                ]
            },
            "ss": (
                "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                f'LISTEN 0      128    127.0.0.1:8010     0.0.0.0:*         users:(("uvicorn",pid={server_pid},fd=7))\n'
            ),
        }
        cfg.update(overrides)
        state_cfg.write_text(json.dumps(cfg), encoding="utf-8")

    fake_systemctl = tmp / "systemctl"
    fake_systemctl.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"cfg = json.load(open({str(state_cfg)!r}))\n"
        "args = sys.argv[1:]\n"
        "if args[:3] == ['show', '-p', 'MainPID']:\n"
        "    u = args[-1]\n"
        "    if 'hold' in u:\n"
        "        print(cfg['hold_main_pid'])\n"
        "    elif u == cfg['proxy_unit'] or u == cfg['proxy_unit'] + '.service':\n"
        "        print(cfg['proxy_main_pid'])\n"
        "    else:\n"
        "        print('0')\n"
        "elif args[:3] == ['show', '-p', 'ExecStart']:\n"
        "    u = args[-1]\n"
        "    print(cfg['maint_exec'] if 'maint' in u else cfg['server_exec'])\n"
        "elif args and args[0] == 'is-active':\n"
        "    st = cfg['maint_active']\n"
        "    print(st)\n"
        "    sys.exit(0 if st in ('active', 'activating') else 3)\n",
        encoding="utf-8",
    )
    fake_systemctl.chmod(0o755)

    fake_lslocks = tmp / "lslocks"
    fake_lslocks.write_text(
        f"#!{sys.executable}\n"
        "import json\n"
        f"cfg = json.load(open({str(state_cfg)!r}))\n"
        "print(json.dumps(cfg['lslocks']))\n",
        encoding="utf-8",
    )
    fake_lslocks.chmod(0o755)

    fake_ss = tmp / "ss"
    fake_ss.write_text(
        f"#!{sys.executable}\n"
        "import json\n"
        f"cfg = json.load(open({str(state_cfg)!r}))\n"
        "print(cfg['ss'], end='')\n",
        encoding="utf-8",
    )
    fake_ss.chmod(0o755)

    env = os.environ.copy()
    env.update(
        VERIFY_SESSIONS_TEST="1",
        SYSTEMCTL=str(fake_systemctl),
        LSLOCKS=str(fake_lslocks),
        SS=str(fake_ss),
        PROC_ROOT=str(proc_root),
        VENV_PYTHON=str(venv_py),
    )
    write_state()
    return {
        "env": env,
        "write_state": write_state,
        "pid_file": pid_file,
        "maint_lock": maint_lock,
        "child_stat": child_stat,
        "proxy_env_file": proxy_env_file,
        "server_exe": server_exe,
        "real_py": real_py,
        "rust_bin": rust_bin,
        "hold_pid": hold_pid,
        "child_pid": child_pid,
        "server_pid": server_pid,
    }


class TestRollbackL1(unittest.TestCase):
    def test_s1_and_s1t_do_not_stop_production_proxy(self):
        """Finding 9: plan section 4 S1/S1T stops only shadow/canary units, never production proxy."""
        for stage in ("S1", "S1T"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                log_file = tmp / "systemctl.log"
                stub = _make_fake_systemctl(tmp, log_file)
                env, _ = _setup_rollback_env(tmp, stub)
                p = subprocess.run([str(ROLLBACK_L1), stage], env=env, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                calls = log_file.read_text(encoding="utf-8").splitlines()
                for unit in (
                    "memory-v2-proxy-rs",
                    "memory-mcp-rs",
                    "memory-mcp-canary-rs",
                    "memory-mcp-canary-py",
                ):
                    self.assertIn(f"stop {unit}", calls)
                self.assertNotIn("stop memory-v2-proxy", calls)
                self.assertNotIn("start memory-v2-proxy-py", calls)

    def test_all_stages_follow_plan_section_4_and_idempotent(self):
        """Finding 9: verify S0, S2R, S2, S3, S4, S5 sequences and never killing maint service."""
        cases = {
            "S0": (
                [
                    "daemon-reload",
                    "stop memory-v2-proxy",
                    "start memory-v2-proxy-py",
                    "VERIFY check-hold --no-hold-lock --proxy-unit memory-v2-proxy-py",
                ],
                False,
                False,
            ),
            "S2R": (["daemon-reload", "restart memory-v2-proxy", "stop memory-mcp-rs"], True, False),
            "S2": (
                [
                    "stop memory-session-maint.timer",
                    "daemon-reload",
                    "restart memory-v2-proxy",
                    "stop memory-mcp-rs",
                    "start memory-session-maint.timer",
                ],
                True,
                True,
            ),
            "S3": (
                [
                    "stop memory-session-maint.timer",
                    "daemon-reload",
                    "restart memory-v2-proxy",
                    "stop memory-mcp-rs",
                    "start memory-session-maint.timer",
                ],
                True,
                True,
            ),
            "S4": (
                [
                    "stop memory-session-maint.timer",
                    "daemon-reload",
                    "stop memory-mcp-v2",
                    "start memory-mcp-v2-py",
                    "restart memory-v2-proxy",
                    "stop memory-mcp-rs",
                    "VERIFY check-hold --no-hold-lock",
                    "start memory-session-maint.timer",
                ],
                True,
                True,
            ),
            "S5": (
                [
                    "stop memory-session-maint.timer",
                    "daemon-reload",
                    "stop memory-mcp-v2",
                    "start memory-mcp-v2-py",
                    "VERIFY check-hold --no-hold-lock",
                    "start memory-session-maint.timer",
                ],
                False,
                True,
            ),
        }
        for stage, (expected_actions, want_proxy_dropin, want_maint_dropin) in cases.items():
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                log_file = tmp / "systemctl.log"
                stub = _make_fake_systemctl(tmp, log_file)
                env, run_sd = _setup_rollback_env(
                    tmp, stub, verify_stub=_make_passing_verify_stub(tmp, log_file)
                )
                p = subprocess.run([str(ROLLBACK_L1), stage], env=env, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                actions = [
                    line
                    for line in log_file.read_text(encoding="utf-8").splitlines()
                    if not line.startswith("show ") and not line.startswith("is-active ")
                ]
                self.assertEqual(actions, expected_actions)
                self.assertNotIn("stop memory-session-maint.service", actions)
                self.assertEqual((run_sd / "memory-v2-proxy.service.d/l1.conf").exists(), want_proxy_dropin)
                self.assertEqual((run_sd / "memory-session-maint.service.d/l1.conf").exists(), want_maint_dropin)
                # R2-10: check-hold gates the exit BEFORE the maint timer comes back.
                if stage in ("S4", "S5"):
                    self.assertLess(
                        actions.index("VERIFY check-hold --no-hold-lock"),
                        actions.index("start memory-session-maint.timer"),
                    )
                p2 = subprocess.run([str(ROLLBACK_L1), stage], env=env, capture_output=True, text=True)
                self.assertEqual(p2.returncode, 0, p2.stderr)

    def test_tolerates_unloaded_units_but_fails_on_real_stop_errors(self):
        """Finding 10: stop_if_loaded skips LoadState=not-found, but propagates real stop/show errors."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file, not_found_units={"memory-mcp-canary-rs", "memory-mcp-canary-py"})
            env, _ = _setup_rollback_env(tmp, stub)
            p = subprocess.run([str(ROLLBACK_L1), "S1"], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertIn("stop memory-v2-proxy-rs", calls)
            self.assertIn("stop memory-mcp-rs", calls)
            self.assertNotIn("stop memory-mcp-canary-rs", calls)
            self.assertNotIn("stop memory-mcp-canary-py", calls)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file, fail_stop_units={"memory-mcp-rs"})
            env, _ = _setup_rollback_env(tmp, stub)
            p = subprocess.run([str(ROLLBACK_L1), "S2"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0, "stop failure on loaded unit must not be hidden")
            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(calls.count("start memory-session-maint.timer"), 1)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file, fail_show=True)
            env, _ = _setup_rollback_env(tmp, stub)
            p = subprocess.run([str(ROLLBACK_L1), "S1"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0, "systemctl show failure must not be hidden")

    def test_f3_proxy_wants_and_check_hold(self):
        """F3: proxy/proxy-py Wants= reset drop-in prevents Conflicts from stopping standby; check-hold decides exit."""
        for stage in ("S0", "S4", "S5"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                proc_root = tmp / "proc"
                real_py = tmp / "usr-bin-python3"
                real_py.write_text("#!/bin/sh\n", encoding="utf-8")
                venv_py = tmp / "venv-python"
                venv_py.symlink_to(real_py)
                rust_bin = tmp / "ai-memory-server"
                rust_bin.write_text("#!/bin/sh\n", encoding="utf-8")

                proxy_pid = 2100
                server_pid = 3100
                (proc_root / str(proxy_pid)).mkdir(parents=True)
                (proc_root / str(proxy_pid) / "environ").write_bytes(
                    b"UPSTREAM_URL=http://127.0.0.1:8010/memory\0UPSTREAM_SESSIONS_URL=http://127.0.0.1:8010/memory\0"
                )
                (proc_root / str(server_pid)).mkdir(parents=True)
                server_exe = proc_root / str(server_pid) / "exe"
                server_exe.symlink_to(real_py)
                server_cgroup = proc_root / str(server_pid) / "cgroup"
                server_cgroup.write_text("0::/system.slice/memory-mcp-v2-py.service\n", encoding="utf-8")

                run_sd = tmp / "run-systemd"
                state_file = tmp / "systemd_state.json"
                state_file.write_text(
                    json.dumps(
                        {
                            "active": {
                                "memory-v2-proxy": True,
                                "memory-v2-proxy-py": False,
                                "memory-mcp-v2": True,
                                "memory-mcp-v2-py": False,
                                "memory-mcp-rs": stage == "S4",
                                "memory-session-maint.timer": True,
                            },
                            "reloaded": False,
                            "wants_cleared": {"memory-v2-proxy": False, "memory-v2-proxy-py": False},
                            "stage": stage,
                        }
                    ),
                    encoding="utf-8",
                )

                # Stateful fake systemd modeling Wants=memory-mcp-v2.service and Conflicts=memory-mcp-v2.service
                fake_systemctl = tmp / "systemctl"
                fake_systemctl.write_text(
                    f"#!{sys.executable}\n"
                    "import json, os, sys\n"
                    "from pathlib import Path\n"
                    f"sf = Path({str(state_file)!r})\n"
                    f"run_sd = Path({str(run_sd)!r})\n"
                    f"server_exe = Path({str(server_exe)!r})\n"
                    f"server_cg = Path({str(server_cgroup)!r})\n"
                    f"real_py = Path({str(real_py)!r})\n"
                    f"rust_bin = Path({str(rust_bin)!r})\n"
                    "st = json.loads(sf.read_text())\n"
                    "args = sys.argv[1:]\n"
                    "cmd = args[0]\n"
                    "def _dropin_clears_wants(unit):\n"
                    "    ddir = run_sd / f'{unit}.service.d'\n"
                    "    if not ddir.is_dir():\n"
                    "        return False\n"
                    "    for p in sorted(ddir.glob('*.conf')):\n"
                    "        lines = [l.strip() for l in p.read_text().splitlines()]\n"
                    "        if 'Wants=' in lines:\n"
                    "            return True\n"
                    "    return False\n"
                    "def _sync_8010():\n"
                    "    if server_exe.is_symlink() or server_exe.exists():\n"
                    "        server_exe.unlink()\n"
                    "    if st['active'].get('memory-mcp-v2-py'):\n"
                    "        server_exe.symlink_to(real_py)\n"
                    "        server_cg.write_text('0::/system.slice/memory-mcp-v2-py.service\\n')\n"
                    "    elif st['active'].get('memory-mcp-v2') and (st['stage'] in ('S4', 'S5') or st.get('v2_is_rust')):\n"
                    "        server_exe.symlink_to(rust_bin)\n"
                    "        server_cg.write_text('0::/system.slice/memory-mcp-v2.service\\n')\n"
                    "    else:\n"
                    "        server_exe.symlink_to(real_py)\n"
                    "        server_cg.write_text('0::/system.slice/memory-mcp-v2.service\\n')\n"
                    "if cmd == 'daemon-reload':\n"
                    "    for u in ('memory-v2-proxy', 'memory-v2-proxy-py'):\n"
                    "        st['wants_cleared'][u] = _dropin_clears_wants(u)\n"
                    "    st['reloaded'] = True\n"
                    "elif cmd == 'show':\n"
                    "    prop = args[2]\n"
                    "    unit = args[-1]\n"
                    "    if prop == 'LoadState':\n"
                    "        print('loaded')\n"
                    "    elif prop == 'Wants':\n"
                    "        u = unit[:-len('.service')] if unit.endswith('.service') else unit\n"
                    "        wants = ['network-online.target']\n"
                    "        if not st['wants_cleared'].get(u, False):\n"
                    "            wants.insert(0, 'memory-mcp-v2.service')\n"
                    "        print(' '.join(wants))\n"
                    "    elif prop == 'MainPID':\n"
                    f"        print({proxy_pid} if 'proxy' in unit else 0)\n"
                    "    elif prop == 'ExecStart':\n"
                    "        if 'maint' in unit:\n"
                    "            print('{ path=/opt/es-memory/venv/bin/python ; argv[]=/opt/es-memory/venv/bin/python /opt/es-memory/app-v2/sessions_maint.py run ; ignore_errors=no }')\n"
                    "        elif unit == 'memory-mcp-v2.service' and (st['stage'] in ('S4', 'S5') or st.get('v2_is_rust')):\n"
                    "            print('{ path=/opt/es-memory/bin/current/ai-memory-server ; argv[]=/opt/es-memory/bin/current/ai-memory-server ; ignore_errors=no }')\n"
                    "        else:\n"
                    "            print('{ path=/opt/es-memory/venv/bin/uvicorn ; argv[]=/opt/es-memory/venv/bin/uvicorn server:app --host 127.0.0.1 --port 8010 ; ignore_errors=no }')\n"
                    "elif cmd == 'is-active':\n"
                    "    unit = args[-1]\n"
                    "    if unit == 'memory-session-maint.service':\n"
                    "        print('inactive'); sys.exit(3)\n"
                    "    active = st['active'].get(unit, False)\n"
                    "    if '--quiet' not in args: print('active' if active else 'inactive')\n"
                    "    sys.exit(0 if active else 3)\n"
                    "elif cmd == 'stop':\n"
                    "    for u in args[1:]:\n"
                    "        st['active'][u] = False\n"
                    "    _sync_8010()\n"
                    "elif cmd in ('start', 'restart'):\n"
                    "    for u in args[1:]:\n"
                    "        st['active'][u] = True\n"
                    "        if u == 'memory-mcp-v2-py':\n"
                    "            st['active']['memory-mcp-v2'] = False\n"
                    "        if u in ('memory-v2-proxy', 'memory-v2-proxy-py'):\n"
                    "            # Model Wants=memory-mcp-v2.service pulling memory-mcp-v2, conflicting with memory-mcp-v2-py\n"
                    "            if not st['wants_cleared'].get(u, False):\n"
                    "                st['active']['memory-mcp-v2'] = True\n"
                    "                st['active']['memory-mcp-v2-py'] = False\n"
                    "    _sync_8010()\n"
                    "sf.write_text(json.dumps(st))\n",
                    encoding="utf-8",
                )
                fake_systemctl.chmod(0o755)

                fake_ss = tmp / "ss"
                fake_ss.write_text(
                    f"#!{sys.executable}\n"
                    "import json\n"
                    f"st = json.load(open({str(state_file)!r}))\n"
                    "print('State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process')\n"
                    f"print('LISTEN 0      128    127.0.0.1:8010     0.0.0.0:*         users:((\"uvicorn\",pid={server_pid},fd=7))')\n"
                    "if st['active'].get('memory-mcp-rs'):\n"
                    "    print('LISTEN 0      128    127.0.0.1:18010    0.0.0.0:*         users:((\"rs\",pid=9999,fd=8))')\n",
                    encoding="utf-8",
                )
                fake_ss.chmod(0o755)

                env, _ = _setup_rollback_env(tmp, fake_systemctl, verify_stub=VERIFY_SESSIONS)
                env.update(
                    RUN_SYSTEMD_DIR=str(run_sd),
                    SS=str(fake_ss),
                    PROC_ROOT=str(proc_root),
                    VENV_PYTHON=str(venv_py),
                )
                p = subprocess.run([str(ROLLBACK_L1), stage], env=env, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, f"{stage} failed:\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}")
                final_st = json.loads(state_file.read_text(encoding="utf-8"))
                if stage == "S0":
                    self.assertTrue(final_st["wants_cleared"]["memory-v2-proxy-py"])
                else:
                    self.assertTrue(final_st["wants_cleared"]["memory-v2-proxy"])
                    self.assertTrue(final_st["active"]["memory-mcp-v2-py"])
                    self.assertFalse(final_st["active"]["memory-mcp-v2"])

                # Negative control (mutation proof): if proxy Wants= reset is stripped from the drop-in,
                # S4 restarting memory-v2-proxy pulls Rust memory-mcp-v2, kills standby, and check-hold FAILS!
                if stage == "S4":
                    rb_dir = Path(env["ROLLBACK_DIR"])
                    (rb_dir / "memory-v2-proxy.l1.conf").write_text(
                        "[Service]\nEnvironment=UPSTREAM_URL=http://127.0.0.1:8010/memory\n"
                        "Environment=UPSTREAM_SESSIONS_URL=http://127.0.0.1:8010/memory\n",
                        encoding="utf-8",
                    )
                    state_file.write_text(
                        json.dumps(
                            {
                                "active": {
                                    "memory-v2-proxy": True,
                                    "memory-v2-proxy-py": False,
                                    "memory-mcp-v2": True,
                                    "memory-mcp-v2-py": False,
                                    "memory-mcp-rs": True,
                                    "memory-session-maint.timer": True,
                                },
                                "reloaded": False,
                                "wants_cleared": {"memory-v2-proxy": False, "memory-v2-proxy-py": False},
                                "stage": "S4",
                            }
                        ),
                        encoding="utf-8",
                    )
                    p_bad = subprocess.run([str(ROLLBACK_L1), "S4"], env=env, capture_output=True, text=True)
                    self.assertNotEqual(
                        p_bad.returncode,
                        0,
                        "S4 must fail check-hold when Wants= reset drop-in is absent",
                    )
                    bad_failures = json.loads(p_bad.stdout.strip().splitlines()[-1])["failures"]
                    self.assertIn(
                        f":8010 pid {server_pid} exe {str(rust_bin.resolve())!r} != {str(real_py.resolve())!r}",
                        bad_failures,
                    )
                    self.assertIn(
                        ":8010 unit memory-mcp-v2.service ExecStart is not uvicorn server:app: "
                        "[['/opt/es-memory/bin/current/ai-memory-server']]",
                        bad_failures,
                    )

                def _reset_world(*, py_active: bool, v2_is_rust: bool) -> None:
                    state_file.write_text(
                        json.dumps(
                            {
                                "active": {
                                    "memory-v2-proxy": True,
                                    "memory-v2-proxy-py": False,
                                    "memory-mcp-v2": not py_active,
                                    "memory-mcp-v2-py": py_active,
                                    "memory-mcp-rs": False,
                                    "memory-session-maint.timer": True,
                                },
                                "reloaded": False,
                                "wants_cleared": {"memory-v2-proxy": False, "memory-v2-proxy-py": False},
                                "stage": "S0",
                                "v2_is_rust": v2_is_rust,
                            }
                        ),
                        encoding="utf-8",
                    )

                def _wants(unit: str) -> str:
                    return subprocess.run(
                        [str(fake_systemctl), "show", "-p", "Wants", "--value", unit],
                        capture_output=True,
                        text=True,
                        check=True,
                    ).stdout.strip()

                rb_dir = Path(env["ROLLBACK_DIR"])
                wants_src = rb_dir / "memory-v2-proxy-wants.l1.conf"
                good_wants = (REPO / "systemd/rollback/memory-v2-proxy-wants.l1.conf").read_text(encoding="utf-8")
                ch_env = dict(env, VERIFY_SESSIONS_TEST="1")
                check_hold = [str(VERIFY_SESSIONS), "check-hold", "--no-hold-lock"]

                # S0 negative control: S0 run after an S4/S5 rollback (memory-mcp-v2 is the Rust
                # binary, memory-mcp-v2-py serves :8010). Starting memory-v2-proxy-py without the
                # Wants= reset pulls Rust memory-mcp-v2 back, which kills the standby.
                if stage == "S0":
                    for with_reset in (True, False):
                        wants_src.write_text(good_wants if with_reset else "[Unit]\n", encoding="utf-8")
                        _reset_world(py_active=True, v2_is_rust=True)
                        p_s0 = subprocess.run([str(ROLLBACK_L1), "S0"], env=env, capture_output=True, text=True)
                        if with_reset:
                            self.assertEqual(_wants("memory-v2-proxy-py"), "network-online.target")
                            self.assertEqual(p_s0.returncode, 0, f"{p_s0.stdout} {p_s0.stderr}")
                        else:
                            self.assertEqual(
                                _wants("memory-v2-proxy-py"), "memory-mcp-v2.service network-online.target"
                            )
                            self.assertNotEqual(p_s0.returncode, 0, "S0 must fail without the Wants= reset")
                            s0_failures = json.loads(p_s0.stdout.strip().splitlines()[-1])["failures"]
                            self.assertIn(
                                f":8010 pid {server_pid} exe {str(rust_bin.resolve())!r} != "
                                f"{str(real_py.resolve())!r}",
                                s0_failures,
                            )

                # S5 never restarts memory-v2-proxy itself, so exercise the drop-in: restart the
                # proxy after S5 (Restart=on-failure or by hand) and re-run check-hold.
                if stage == "S5":
                    for with_reset in (True, False):
                        wants_src.write_text(good_wants if with_reset else "[Unit]\n", encoding="utf-8")
                        _reset_world(py_active=False, v2_is_rust=True)
                        p_s5 = subprocess.run([str(ROLLBACK_L1), "S5"], env=env, capture_output=True, text=True)
                        self.assertEqual(p_s5.returncode, 0, f"{p_s5.stdout} {p_s5.stderr}")
                        subprocess.run([str(fake_systemctl), "restart", "memory-v2-proxy"], check=True)
                        p_after = subprocess.run(check_hold, env=ch_env, capture_output=True, text=True)
                        if with_reset:
                            self.assertEqual(_wants("memory-v2-proxy"), "network-online.target")
                            self.assertEqual(p_after.returncode, 0, p_after.stdout)
                        else:
                            self.assertNotEqual(p_after.returncode, 0, "proxy restart must pull Rust back")
                            self.assertIn(
                                f":8010 pid {server_pid} exe {str(rust_bin.resolve())!r} != "
                                f"{str(real_py.resolve())!r}",
                                json.loads(p_after.stdout)["failures"],
                            )

    def test_f5_precheck_and_prod_recovery(self):
        """F5: verify replacement is loaded before stopping prod; on start failure log and restart prod."""
        for stage, prod_unit, standby_unit in (
            ("S0", "memory-v2-proxy", "memory-v2-proxy-py"),
            ("S4", "memory-mcp-v2", "memory-mcp-v2-py"),
            ("S5", "memory-mcp-v2", "memory-mcp-v2-py"),
        ):
            # Case A: replacement unit not-found -> fail early WITHOUT stopping production unit
            with self.subTest(stage=stage, case="not_found"), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                log_file = tmp / "systemctl.log"
                stub = _make_fake_systemctl(tmp, log_file, not_found_units={standby_unit})
                env, _ = _setup_rollback_env(tmp, stub)
                p = subprocess.run([str(ROLLBACK_L1), stage], env=env, capture_output=True, text=True)
                self.assertNotEqual(p.returncode, 0, f"{stage} must fail when {standby_unit} is not-found")
                calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertNotIn(f"stop {prod_unit}", calls, "must never stop production before checking replacement")

            # Case B: replacement unit fails to start -> stop standby, restart prod, report after the attempt
            for recovery_ok in (True, False):
                with self.subTest(stage=stage, case="start_fail", recovery_ok=recovery_ok), \
                        tempfile.TemporaryDirectory() as td:
                    tmp = Path(td)
                    log_file = tmp / "systemctl.log"
                    fail_start = {standby_unit} if recovery_ok else {standby_unit, prod_unit}
                    stub = _make_fake_systemctl(tmp, log_file, fail_start_units=fail_start, echo_stderr=True)
                    env, _ = _setup_rollback_env(tmp, stub)
                    p = subprocess.run([str(ROLLBACK_L1), stage], env=env, capture_output=True, text=True)
                    self.assertNotEqual(p.returncode, 0)
                    calls = log_file.read_text(encoding="utf-8").splitlines()
                    self.assertIn(f"start {prod_unit}", calls, "must attempt to restart stopped production unit")
                    self.assertGreater(calls.index(f"start {prod_unit}"), calls.index(f"stop {standby_unit}"))
                    outcome = f"recovery: restarted {prod_unit}" if recovery_ok else f"recovery FAILED {prod_unit}"
                    self.assertIn(outcome, p.stderr)
                    self.assertLess(p.stderr.index(f"systemctl start {prod_unit}"), p.stderr.index(outcome))
                    self.assertNotIn("PRODUCTION UNIT STOPPED", p.stderr)
                    if stage in ("S4", "S5"):
                        self.assertEqual(calls.count("start memory-session-maint.timer"), 1)

    def test_f7_signals_restore_timer(self):
        """F7: TERM, INT or HUP during wait_listen_8010 restores the maint timer once and exits non-zero."""
        for sig, want_rc in ((signal.SIGTERM, 143), (signal.SIGINT, 130), (signal.SIGHUP, 129)):
            with self.subTest(signal=sig.name), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                log_file = tmp / "systemctl.log"
                stub = _make_fake_systemctl(tmp, log_file)
                env, _ = _setup_rollback_env(tmp, stub)
                env.pop("SKIP_WAIT_8010", None)
                sock = socket.socket()
                sock.bind(("127.0.0.1", 0))
                closed_port = sock.getsockname()[1]
                sock.close()
                env["WAIT_PORT"] = str(closed_port)
                env["WAIT_TIMEOUT"] = "15"

                proc = subprocess.Popen(
                    [str(ROLLBACK_L1), "S4"],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline:
                        if log_file.exists() and "start memory-mcp-v2-py" in log_file.read_text(encoding="utf-8"):
                            break
                        time.sleep(0.05)
                    time.sleep(0.2)
                    proc.send_signal(sig)
                    out, err = proc.communicate(timeout=5)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.communicate()

                self.assertEqual(proc.returncode, want_rc, f"{sig.name} exit: {out} {err}")
                calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(
                    calls.count("start memory-session-maint.timer"),
                    1,
                    f"{sig.name} trap did not restore maint timer once: {calls}",
                )

    def test_f8_err_trap_requires_set_E(self):
        """F8 / Finding 14: a command failing inside a function restores the timer only with set -E."""
        for label in ("stop_inside_stop_if_loaded", "install_inside_install_function"):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)

                def _env_for(log: Path) -> dict[str, str]:
                    if label == "stop_inside_stop_if_loaded":
                        sc = _make_fake_systemctl(tmp, log, fail_stop_units={"memory-mcp-rs"})
                        env, _ = _setup_rollback_env(tmp, sc)
                    else:
                        sc = _make_fake_systemctl(tmp, log)
                        env, _ = _setup_rollback_env(tmp, sc)
                        blocker = tmp / "not-a-dir"
                        blocker.write_text("", encoding="utf-8")
                        env["RUN_SYSTEMD_DIR"] = str(blocker / "run")
                    return env

                stage = "S2" if label == "stop_inside_stop_if_loaded" else "S5"
                log_file = tmp / "systemctl.log"
                p = subprocess.run([str(ROLLBACK_L1), stage], env=_env_for(log_file), capture_output=True, text=True)
                self.assertNotEqual(p.returncode, 0)
                calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertIn("stop memory-session-maint.timer", calls)
                self.assertEqual(
                    calls.count("start memory-session-maint.timer"),
                    1,
                    f"{label}: ERR trap did not restore timer once: {calls}",
                )

                # Mutation proof: removing -E from set -eEuo pipefail makes the SAME run miss the ERR trap
                mutated = tmp / "rollback-l1-no-E"
                src = ROLLBACK_L1.read_text(encoding="utf-8")
                self.assertIn("set -eEuo pipefail", src)
                mutated.write_text(src.replace("set -eEuo pipefail", "set -euo pipefail", 1), encoding="utf-8")
                mutated.chmod(0o755)
                log_mut = tmp / "systemctl-mut.log"
                p_mut = subprocess.run([str(mutated), stage], env=_env_for(log_mut), capture_output=True, text=True)
                self.assertNotEqual(p_mut.returncode, 0)
                calls_mut = log_mut.read_text(encoding="utf-8").splitlines()
                self.assertEqual(
                    calls_mut.count("start memory-session-maint.timer"),
                    0,
                    f"{label}: expected mutation without set -E to miss ERR trap, got {calls_mut}",
                )

    def test_f12_test_env_gate_and_health(self):
        """F12: test override env vars are ignored without ROLLBACK_L1_TEST=1; wait probes HTTP /health, not bare TCP."""
        # 1. Without ROLLBACK_L1_TEST=1, SYSTEMCTL override must be ignored
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            marker = tmp / "fake-called"
            fake_sc = tmp / "fake-sc"
            fake_sc.write_text(f"#!/usr/bin/env bash\ntouch {json.dumps(str(marker))}\nexit 0\n", encoding="utf-8")
            fake_sc.chmod(0o755)
            env = {
                "PATH": "/usr/bin:/bin",
                "SYSTEMCTL": str(fake_sc),
                "RUN_SYSTEMD_DIR": str(tmp / "run"),
                "ROLLBACK_DIR": str(tmp / "rb"),
                "SKIP_WAIT_8010": "1",
                "WAIT_PORT": "19999",
            }
            # Run with invalid stage after setting env? No, S1 invokes systemctl show -> must NOT call fake_sc!
            # Use PATH pointing only to a temp dir with a dummy 'systemctl' that exits 42 so we never touch host systemd!
            safe_bin = tmp / "safe_bin"
            safe_bin.mkdir()
            sys_sc = safe_bin / "systemctl"
            sys_sc.write_text("#!/usr/bin/env bash\nexit 42\n", encoding="utf-8")
            sys_sc.chmod(0o755)
            env["PATH"] = f"{safe_bin}:/usr/bin:/bin"
            p = subprocess.run([str(ROLLBACK_L1), "S1"], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 42, f"without ROLLBACK_L1_TEST=1 must ignore SYSTEMCTL override: {p.stderr}")
            self.assertFalse(marker.exists(), "SYSTEMCTL override was honored without ROLLBACK_L1_TEST=1")

        # 2. Bare TCP socket (accepts and closes without HTTP) must FAIL wait_listen_8010
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file)
            env, _ = _setup_rollback_env(tmp, stub)
            env.pop("SKIP_WAIT_8010", None)
            stop_flag = threading.Event()
            srv_sock = socket.socket()
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(5)
            srv_sock.settimeout(0.2)
            tcp_port = srv_sock.getsockname()[1]

            def _bare_tcp():
                while not stop_flag.is_set():
                    try:
                        conn, _ = srv_sock.accept()
                        conn.close()
                    except socket.timeout:
                        continue
                    except OSError:
                        break

            th = threading.Thread(target=_bare_tcp, daemon=True)
            th.start()
            try:
                env["WAIT_PORT"] = str(tcp_port)
                env["WAIT_TIMEOUT"] = "1"
                p_tcp = subprocess.run([str(ROLLBACK_L1), "S5"], env=env, capture_output=True, text=True)
                self.assertNotEqual(p_tcp.returncode, 0, "bare TCP accept must NOT pass /health readiness probe")
            finally:
                stop_flag.set()
                srv_sock.close()

        # 3. HTTP /health returning 503 then 200 retries and succeeds
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file)
            env, _ = _setup_rollback_env(tmp, stub)
            env.pop("SKIP_WAIT_8010", None)
            calls = {"n": 0, "paths": []}

            class HealthHandler(BaseHTTPRequestHandler):
                def do_GET(self):
                    calls["n"] += 1
                    calls["paths"].append(self.path)
                    if calls["n"] == 1:
                        self.send_response(503)
                    else:
                        self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")

                def log_message(self, *args):
                    pass

            srv = HTTPServer(("127.0.0.1", 0), HealthHandler)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                env["WAIT_PORT"] = str(srv.server_port)
                env["WAIT_TIMEOUT"] = "4"
                p_http = subprocess.run([str(ROLLBACK_L1), "S5"], env=env, capture_output=True, text=True)
                self.assertEqual(p_http.returncode, 0, p_http.stderr)
                self.assertGreaterEqual(calls["n"], 2)
                self.assertTrue(all(path == "/health" for path in calls["paths"]), calls["paths"])
            finally:
                srv.shutdown()
                srv.server_close()

        # 4. Broken python3 must fail immediately and NOT print "did not listen"
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file)
            env, _ = _setup_rollback_env(tmp, stub)
            env.pop("SKIP_WAIT_8010", None)
            bad_py = tmp / "bad-py"
            bad_py.write_text("#!/usr/bin/env bash\necho 'ImportError' >&2; exit 2\n", encoding="utf-8")
            bad_py.chmod(0o755)
            env["PYTHON_BIN"] = str(bad_py)
            env["WAIT_TIMEOUT"] = "10"
            t0 = time.monotonic()
            p_py = subprocess.run([str(ROLLBACK_L1), "S5"], env=env, capture_output=True, text=True)
            elapsed = time.monotonic() - t0
            self.assertNotEqual(p_py.returncode, 0)
            self.assertIn("health probe command failed", p_py.stderr)
            self.assertNotIn("did not become ready within", p_py.stderr)
            self.assertLess(elapsed, 10, f"broken probe must fail at once, took {elapsed:.1f}s")

    def test_f13_preserve_maint_timer_state(self):
        """F13: if maint timer was already inactive before rollback-l1, do not start it on success or failure."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file, timer_active=False)
            env, _ = _setup_rollback_env(tmp, stub)
            p = subprocess.run([str(ROLLBACK_L1), "S2"], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertNotIn("stop memory-session-maint.timer", calls)
            self.assertNotIn("start memory-session-maint.timer", calls)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file, timer_active=False, fail_restart_units={"memory-v2-proxy"})
            env, _ = _setup_rollback_env(tmp, stub)
            p = subprocess.run([str(ROLLBACK_L1), "S2"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)
            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertNotIn("start memory-session-maint.timer", calls)

    def test_f14_canary_env_example_readme(self):
        """F14: systemd/rollback/canary.env.example exists and README states Python canary does not write SESSION_WRITE_JOURNAL."""
        self.assertTrue(CANARY_ENV_EXAMPLE.is_file(), f"missing {CANARY_ENV_EXAMPLE}")
        ex_text = CANARY_ENV_EXAMPLE.read_text(encoding="utf-8")
        self.assertIn("PROXY_SHARED_SECRET=", ex_text)
        self.assertIn("SESSION_SCOPE_POLICY=", ex_text)
        self.assertIn("SESSION_ARCHIVE_BACKEND=none", ex_text)
        readme = ROLLBACK_README.read_text(encoding="utf-8")
        self.assertIn("SESSION_WRITE_JOURNAL", readme)
        self.assertIn("canary.env.example", readme)

    def test_f15_drop_install_never_enable(self):
        """F15: standby/canary units have no [Install] section and README states never enable standby units."""
        for unit in (V2_PY_UNIT, CANARY_PY_UNIT, PROXY_PY_UNIT):
            text = unit.read_text(encoding="utf-8")
            self.assertNotIn("[Install]", text, f"{unit.name} must not have [Install]")
            self.assertNotIn("WantedBy=", text, f"{unit.name} must not have WantedBy=")
        raw = ROLLBACK_README.read_text(encoding="utf-8")
        self.assertIn("Never run `systemctl enable` on standby or canary units", raw)
        self.assertIn("it never\nstarts a canary unit", raw)
        self.assertNotIn("They are started manually by `bin/rollback-l1`", raw)
        self.assertIn("`memory-v2-proxy-py.service` and `memory-mcp-canary-py.service` omit `[Install]`", raw)

    def test_f17_readme_stages_reboot(self):
        """F17 / Finding 14-15: README lists every stage name S0..S5 and explains reboot non-persistence."""
        self.assertTrue(ROLLBACK_README.is_file(), f"missing {ROLLBACK_README}")
        raw = ROLLBACK_README.read_text(encoding="utf-8")
        rows = [line for line in raw.splitlines() if line.startswith("| `S")]
        row_stages = [line.split("|")[1].strip() for line in rows]
        self.assertEqual(row_stages, ["`S0`", "`S1`, `S1T`", "`S2R`", "`S2`, `S3`", "`S4`", "`S5`"])
        usage = ROLLBACK_L1.read_text(encoding="utf-8")
        self.assertIn('echo "Usage: $0 <S0|S1|S1T|S2R|S2|S3|S4|S5>"', usage)
        self.assertIn("L1 rollback is not reboot-persistent:", raw)
        self.assertIn("`/run/systemd/system/*.service.d/` live on tmpfs", raw)
        self.assertIn("disappear when CT 119 reboots", raw)
        self.assertIn("reverts CT 119\n  to the pre-L1 Rust configuration", raw)
        self.assertIn("Complete L2 rollback", raw)
        self.assertIn("re-run\n  `bin/rollback-l1 <stage>`", raw)


    def test_r2_2_standby_never_ready_recovers_production(self):
        """R2-2/R2-7: standby starts but never answers on :8010 -> stop standby, restart prod, report after."""
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()
        for stage in ("S4", "S5"):
            for recovery_ok in (True, False):
                with self.subTest(stage=stage, recovery_ok=recovery_ok), tempfile.TemporaryDirectory() as td:
                    tmp = Path(td)
                    log_file = tmp / "systemctl.log"
                    fail_start = set() if recovery_ok else {"memory-mcp-v2"}
                    stub = _make_fake_systemctl(tmp, log_file, fail_start_units=fail_start, echo_stderr=True)
                    env, _ = _setup_rollback_env(tmp, stub, verify_stub=_make_passing_verify_stub(tmp, log_file))
                    env.pop("SKIP_WAIT_8010", None)
                    env["WAIT_PORT"] = str(closed_port)
                    env["WAIT_TIMEOUT"] = "2"
                    p = subprocess.run([str(ROLLBACK_L1), stage], env=env, capture_output=True, text=True)
                    self.assertNotEqual(p.returncode, 0, p.stderr)
                    calls = [
                        c
                        for c in log_file.read_text(encoding="utf-8").splitlines()
                        if not c.startswith(("show ", "is-active "))
                    ]
                    i_standby = calls.index("start memory-mcp-v2-py")
                    self.assertEqual(
                        calls[i_standby + 1 : i_standby + 3], ["stop memory-mcp-v2-py", "start memory-mcp-v2"], calls
                    )
                    self.assertNotIn("restart memory-v2-proxy", calls)
                    self.assertFalse(any(c.startswith("VERIFY ") for c in calls), calls)
                    self.assertEqual(calls[-1], "start memory-session-maint.timer")
                    self.assertEqual(calls.count("start memory-session-maint.timer"), 1)
                    self.assertIn("memory-mcp-v2-py did not become ready", p.stderr)
                    outcome = "recovery: restarted memory-mcp-v2" if recovery_ok else "recovery FAILED memory-mcp-v2"
                    self.assertIn(outcome, p.stderr)
                    self.assertLess(p.stderr.index("systemctl start memory-mcp-v2\n"), p.stderr.index(outcome))

    def test_r2_3_production_branch_strips_verify_overrides(self):
        """R2-3: without ROLLBACK_L1_TEST=1, check-hold overrides and VERIFY_SESSIONS_TEST never reach children."""
        names = ("SYSTEMCTL", "LSLOCKS", "SS", "PROC_ROOT", "VENV_PYTHON", "VERIFY_SESSIONS_TEST")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            dump = tmp / "child-env.json"
            safe_bin = tmp / "safe_bin"
            safe_bin.mkdir()
            sys_sc = safe_bin / "systemctl"
            sys_sc.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                f"json.dump({{k: os.environ.get(k) for k in {list(names)!r}}}, open({str(dump)!r}, 'w'))\n"
                "sys.exit(42)\n",
                encoding="utf-8",
            )
            sys_sc.chmod(0o755)
            env = {
                "PATH": f"{safe_bin}:/usr/bin:/bin",
                "SYSTEMCTL": str(tmp / "fake-sc"),
                "LSLOCKS": str(tmp / "fake-lslocks"),
                "SS": str(tmp / "fake-ss"),
                "PROC_ROOT": str(tmp / "proc"),
                "VENV_PYTHON": str(tmp / "venv-python"),
                "VERIFY_SESSIONS_TEST": "1",
            }
            p = subprocess.run([str(ROLLBACK_L1), "S1"], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 42, p.stderr)
            self.assertEqual(json.loads(dump.read_text(encoding="utf-8")), {k: None for k in names})

        # Test branch: VERIFY_SESSIONS_TEST=1 is exported to verify-sessions even if the caller lacks it.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file)
            seen = tmp / "verify-env"
            vstub = tmp / "verify-env-stub"
            vstub.write_text(
                f'#!/usr/bin/env bash\necho "${{VERIFY_SESSIONS_TEST-unset}}" > {json.dumps(str(seen))}\n'
                "echo '{\"ok\": true}'\n",
                encoding="utf-8",
            )
            vstub.chmod(0o755)
            env, _ = _setup_rollback_env(tmp, stub, verify_stub=vstub)
            env.pop("VERIFY_SESSIONS_TEST", None)
            p = subprocess.run([str(ROLLBACK_L1), "S0"], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(seen.read_text(encoding="utf-8").strip(), "1")

    def test_r2_10_check_hold_failure_restores_timer_after_gate(self):
        """R2-10: in S4/S5 a failing check-hold exits non-zero; the trap restores the timer after the gate ran."""
        for stage in ("S4", "S5"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                log_file = tmp / "systemctl.log"
                stub = _make_fake_systemctl(tmp, log_file)
                env, _ = _setup_rollback_env(
                    tmp, stub, verify_stub=_make_passing_verify_stub(tmp, log_file, exit_code=1)
                )
                p = subprocess.run([str(ROLLBACK_L1), stage], env=env, capture_output=True, text=True)
                self.assertEqual(p.returncode, 1, p.stderr)
                calls = [
                    c
                    for c in log_file.read_text(encoding="utf-8").splitlines()
                    if not c.startswith(("show ", "is-active "))
                ]
                self.assertEqual(calls[-2:], ["VERIFY check-hold --no-hold-lock", "start memory-session-maint.timer"])
                self.assertEqual(calls.count("start memory-session-maint.timer"), 1)

    def test_r2_11_missing_dropin_source_fails_before_any_unit_change(self):
        """R2-11: a missing drop-in source stops the stage before any systemctl call, naming the file."""
        cases = {
            "S0": ["memory-v2-proxy-wants.l1.conf"],
            "S2R": ["memory-v2-proxy.l1.conf"],
            "S2": ["memory-v2-proxy.l1.conf", "memory-session-maint.py.conf"],
            "S3": ["memory-v2-proxy.l1.conf", "memory-session-maint.py.conf"],
            "S4": ["memory-v2-proxy.l1.conf", "memory-session-maint.py.conf"],
            "S5": ["memory-v2-proxy-wants.l1.conf", "memory-session-maint.py.conf"],
        }
        for stage, needed in cases.items():
            for missing in needed:
                with self.subTest(stage=stage, missing=missing), tempfile.TemporaryDirectory() as td:
                    tmp = Path(td)
                    log_file = tmp / "systemctl.log"
                    stub = _make_fake_systemctl(tmp, log_file)
                    env, run_sd = _setup_rollback_env(tmp, stub)
                    (Path(env["ROLLBACK_DIR"]) / missing).unlink()
                    p = subprocess.run([str(ROLLBACK_L1), stage], env=env, capture_output=True, text=True)
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn(
                        f"ERROR: missing drop-in source {Path(env['ROLLBACK_DIR']) / missing}; nothing was stopped",
                        p.stderr,
                    )
                    self.assertFalse(log_file.exists(), log_file.read_text(encoding="utf-8") if log_file.exists() else "")
                    self.assertFalse(run_sd.exists())

        raw = ROLLBACK_README.read_text(encoding="utf-8")
        deploy = raw[raw.index("## Deployment") : raw.index("## Stage Actions")]
        for name in (
            "memory-v2-proxy.l1.conf",
            "memory-v2-proxy-wants.l1.conf",
            "memory-session-maint.py.conf",
            "embedding-v4.env.example",
        ):
            self.assertIn(f"`systemd/rollback/{name}`", deploy)

class TestCanaryUnitsAndIsolation(unittest.TestCase):
    def test_canary_py_unit_enforces_isolation_under_systemd_precedence(self):
        """Finding 11: EnvironmentFile overrides Environment=; canary-py must enforce isolation or refuse."""
        envs, env_files, exec_pre = _parse_unit_directives(CANARY_PY_UNIT)
        env_keys = {k for k, _ in envs}
        self.assertNotIn("SESSION_ARCHIVE_BACKEND", env_keys)
        self.assertNotIn("SESSION_SCOPE_POLICY", env_keys)
        paths = [p for _, p in env_files]
        self.assertIn("/opt/es-memory/memory-v2.env", paths)
        idx_v2 = paths.index("/opt/es-memory/memory-v2.env")
        later = env_files[idx_v2 + 1 :]
        self.assertTrue(any(not opt for opt, _ in later))
        self.assertTrue(
            any(
                "verify-sessions" in line
                and "check-canary-env" in line
                and "--prod-secret-file /opt/es-memory/proxy-secret.env" in line
                for line in exec_pre
            ),
            f"canary-py ExecStartPre must check prod-secret-file: {exec_pre}",
        )

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            prod_env = tmp / "memory-v2.env"
            prod_policy = json.dumps(
                {
                    "rules": [
                        {
                            "match": {"grant": "client_credentials", "client_id": "session-search-pro-dev"},
                            "host": "pro-dev",
                            "scopes": ["sessions:ingest", "sessions:read"],
                        },
                        {
                            "match": {"grant": "authorization_code", "sub": "owner@example.com"},
                            "host": None,
                            "scopes": ["sessions:read", "sessions:purge"],
                        },
                    ]
                }
            )
            prod_env.write_text(
                "\n".join(
                    [
                        "ES_URL=https://127.0.0.1:9200",
                        "SESSION_ARCHIVE_BACKEND=s3",
                        "SESSION_ARCHIVE_BUCKET=prod-bucket",
                        f"SESSION_SCOPE_POLICY='{prod_policy}'",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            canary_env_path = [p for opt, p in later if not opt][0]
            canary_file = tmp / "canary.env"

            # Case 1: canary.env only sets PROXY_SHARED_SECRET -> prod s3 + pro-dev policy leaks -> REFUSE
            canary_file.write_text("PROXY_SHARED_SECRET=canary-only-secret\n", encoding="utf-8")
            merged = _simulate_systemd_env(
                CANARY_PY_UNIT,
                {"/opt/es-memory/memory-v2.env": prod_env, canary_env_path: canary_file},
            )
            p_leak = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env"],
                env={**os.environ, **merged},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_leak.returncode, 0)

            # Case 2: canary.env sets canary-only SESSION_SCOPE_POLICY -> PASSES
            canary_policy = json.dumps(
                {
                    "rules": [
                        {
                            "match": {"grant": "client_credentials", "client_id": "canary-client"},
                            "host": "canary",
                            "scopes": ["sessions:ingest", "sessions:read"],
                        },
                        {
                            "match": {"grant": "authorization_code", "sub": "canary-owner@example.com"},
                            "host": None,
                            "scopes": ["sessions:read", "sessions:purge"],
                        },
                    ]
                }
            )
            canary_file.write_text(
                f"PROXY_SHARED_SECRET=canary-only-secret\nSESSION_SCOPE_POLICY='{canary_policy}'\n",
                encoding="utf-8",
            )
            merged_ok = _simulate_systemd_env(
                CANARY_PY_UNIT,
                {"/opt/es-memory/memory-v2.env": prod_env, canary_env_path: canary_file},
            )
            p_ok = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env"],
                env={**os.environ, **merged_ok},
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_ok.returncode, 0, f"{p_ok.stdout} {p_ok.stderr}")

            # Case 3: canary.env sets SESSION_ARCHIVE_BACKEND=none -> PASSES
            canary_file.write_text(
                "PROXY_SHARED_SECRET=canary-only-secret\nSESSION_ARCHIVE_BACKEND=none\nSESSION_SCOPE_POLICY=\n",
                encoding="utf-8",
            )
            merged_none = _simulate_systemd_env(
                CANARY_PY_UNIT,
                {"/opt/es-memory/memory-v2.env": prod_env, canary_env_path: canary_file},
            )
            p_none = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env"],
                env={**os.environ, **merged_none},
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_none.returncode, 0, p_none.stdout)

            # Case 4: production index leaks -> REFUSE
            bad_idx = dict(merged_ok, FACT_INDEX="memory-fact-v4")
            p_idx = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env"],
                env={**os.environ, **bad_idx},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_idx.returncode, 0)

            # Case 5: reusing prod secret -> REFUSE without echoing secret
            prod_secret_file = tmp / "proxy-secret.env"
            prod_secret_file.write_text("PROXY_SHARED_SECRET=super-prod-secret-xyz\n", encoding="utf-8")
            same_sec = dict(merged_ok, PROXY_SHARED_SECRET="super-prod-secret-xyz")
            p_sec = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env", "--prod-secret-file", str(prod_secret_file)],
                env={**os.environ, **same_sec},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_sec.returncode, 0)
            self.assertNotIn("super-prod-secret-xyz", p_sec.stdout + p_sec.stderr)

            # Case 6: --require-canary-journal rejects prod journal path and accepts canary path
            bad_journal = dict(merged_ok, SESSION_WRITE_JOURNAL="/var/lib/ai-memory/session-writes.jsonl")
            p_jbad = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env", "--require-canary-journal"],
                env={**os.environ, **bad_journal},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_jbad.returncode, 0)
            good_journal = dict(merged_ok, SESSION_WRITE_JOURNAL="/var/lib/ai-memory/canary/session-writes.jsonl")
            p_jok = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env", "--require-canary-journal"],
                env={**os.environ, **good_journal},
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_jok.returncode, 0, p_jok.stdout)

    def test_f11_prod_secret_file_errors(self):
        """F11: check-canary-env must fail when --prod-secret-file is unreadable or lacks PROXY_SHARED_SECRET."""
        valid_env = {
            "FACT_INDEX": "rust-canary-fact",
            "KNOWLEDGE_INDEX": "rust-canary-knowledge",
            "EPISODE_INDEX": "rust-canary-episode",
            "STATS_INDEX": "rust-canary-stats",
            "ALL_ALIAS": "rust-canary-all",
            "SESSION_INDEX": "rust-canary-session",
            "SESSION_MESSAGE_INDEX": "rust-canary-session-message",
            "SESSION_ARCHIVE_BACKEND": "none",
            "PROXY_SHARED_SECRET": "canary-secret",
        }
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # Unreadable / missing prod-secret-file -> MUST FAIL
            p_missing = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env", "--prod-secret-file", str(tmp / "missing.env")],
                env={**os.environ, **valid_env},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_missing.returncode, 0, f"unreadable --prod-secret-file must fail: {p_missing.stdout}")

            # Present file with no PROXY_SHARED_SECRET key -> MUST FAIL
            keyless = tmp / "keyless.env"
            keyless.write_text("# comment only\nOTHER_VAR=1\n", encoding="utf-8")
            p_keyless = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env", "--prod-secret-file", str(keyless)],
                env={**os.environ, **valid_env},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_keyless.returncode, 0, f"keyless --prod-secret-file must fail: {p_keyless.stdout}")

            # Present file with distinct PROXY_SHARED_SECRET -> PASSES
            good_prod = tmp / "prod.env"
            good_prod.write_text("PROXY_SHARED_SECRET=different-prod-secret\n", encoding="utf-8")
            p_ok = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env", "--prod-secret-file", str(good_prod)],
                env={**os.environ, **valid_env},
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout)

    def test_f4_v2_py_v4_env_precedence(self):
        """F4 / Finding 1: memory-mcp-v2-py.service requires embedding-v4.env (no '-') and verifies v4 env under systemd precedence."""
        _, env_files, exec_pre = _parse_unit_directives(V2_PY_UNIT)
        v4_entries = [(opt, p) for opt, p in env_files if p == "/opt/es-memory/embedding-v4.env"]
        self.assertEqual(v4_entries, [(False, "/opt/es-memory/embedding-v4.env")], "embedding-v4.env must be required (no '-')")
        self.assertTrue(
            any("verify-sessions" in line and "check-v4-env" in line for line in exec_pre),
            f"v2-py should guard v4 env in ExecStartPre: {exec_pre}",
        )

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # memory-v2.env attempts to set legacy voyage-3-large
            prod_env = tmp / "memory-v2.env"
            prod_env.write_text(
                "ES_URL=https://127.0.0.1:9200\nEMBEDDING_MODEL=voyage-3-large\nEMBEDDING_DIMENSIONS=1024\n",
                encoding="utf-8",
            )
            # Missing embedding-v4.env must fail systemd EnvironmentFile load
            with self.assertRaises(FileNotFoundError):
                _simulate_systemd_env(V2_PY_UNIT, {"/opt/es-memory/memory-v2.env": prod_env})

            # Present embedding-v4.env overrides memory-v2.env to voyage-4-large and -v4 indices
            v4_env = tmp / "embedding-v4.env"
            v4_env.write_text(
                "\n".join(
                    [
                        "EMBEDDING_MODEL=voyage-4-large",
                        "FACT_INDEX=memory-fact-v4",
                        "KNOWLEDGE_INDEX=memory-knowledge-v4",
                        "EPISODE_INDEX=memory-episode-v4",
                        "SESSION_INDEX=memory-session-v4",
                        "SESSION_MESSAGE_INDEX=memory-session-message-v4",
                        "ALL_ALIAS=memory-all-v4",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            merged = _simulate_systemd_env(
                V2_PY_UNIT,
                {"/opt/es-memory/memory-v2.env": prod_env, "/opt/es-memory/embedding-v4.env": v4_env},
            )
            self.assertEqual(merged["EMBEDDING_MODEL"], "voyage-4-large")
            self.assertEqual(merged["FACT_INDEX"], "memory-fact-v4")
            self.assertEqual(merged["ALL_ALIAS"], "memory-all-v4")

            p_ok = subprocess.run(
                [str(VERIFY_SESSIONS), "check-v4-env"],
                env={**os.environ, **merged},
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout)

            # Wrong EMBEDDING_MODEL or EMBEDDING_DIMENSIONS fails check-v4-env
            p_bad = subprocess.run(
                [str(VERIFY_SESSIONS), "check-v4-env"],
                env={**os.environ, **merged, "EMBEDDING_MODEL": "voyage-3-large"},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_bad.returncode, 0)


    def test_r2_4_prod_secret_checked_reported(self):
        """R2-4: check-canary-env reports prod_secret_checked; the canary unit passes --prod-secret-file."""
        import shlex

        valid_env = {
            "FACT_INDEX": "rust-canary-fact",
            "KNOWLEDGE_INDEX": "rust-canary-knowledge",
            "EPISODE_INDEX": "rust-canary-episode",
            "STATS_INDEX": "rust-canary-stats",
            "ALL_ALIAS": "rust-canary-all",
            "SESSION_INDEX": "rust-canary-session",
            "SESSION_MESSAGE_INDEX": "rust-canary-session-message",
            "SESSION_ARCHIVE_BACKEND": "none",
            "PROXY_SHARED_SECRET": "canary-secret",
        }

        def run(*extra: str) -> tuple[int, dict]:
            res = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env", *extra],
                env={**os.environ, **valid_env},
                capture_output=True,
                text=True,
            )
            return res.returncode, json.loads(res.stdout)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            rc, out = run()
            self.assertEqual(rc, 0, out)
            self.assertIs(out["prod_secret_checked"], False)

            good_prod = tmp / "prod.env"
            good_prod.write_text("PROXY_SHARED_SECRET=different-prod-secret\n", encoding="utf-8")
            rc, out = run("--prod-secret-file", str(good_prod))
            self.assertEqual(rc, 0, out)
            self.assertIs(out["prod_secret_checked"], True)

            same_prod = tmp / "same.env"
            same_prod.write_text("PROXY_SHARED_SECRET=canary-secret\n", encoding="utf-8")
            rc, out = run("--prod-secret-file", str(same_prod))
            self.assertEqual(rc, 1, out)
            self.assertIs(out["prod_secret_checked"], True)
            self.assertIn("PROXY_SHARED_SECRET must not match production proxy-secret.env", out["failures"])

            rc, out = run("--prod-secret-file", str(tmp / "missing.env"))
            self.assertEqual(rc, 1, out)
            self.assertIs(out["prod_secret_checked"], False)

        _, _, exec_pre = _parse_unit_directives(CANARY_PY_UNIT)
        canary_checks = [shlex.split(line) for line in exec_pre if "check-canary-env" in line]
        self.assertEqual(len(canary_checks), 1, exec_pre)
        argv = canary_checks[0]
        self.assertIn("--prod-secret-file", argv)
        self.assertEqual(argv[argv.index("--prod-secret-file") + 1], "/opt/es-memory/proxy-secret.env")

    def test_r2_9_embedding_v4_env_example(self):
        """R2-9: embedding-v4.env.example satisfies check-v4-env over a legacy memory-v2.env and is in the README."""
        self.assertTrue(EMBEDDING_V4_EXAMPLE.is_file(), f"missing {EMBEDDING_V4_EXAMPLE}")
        self.assertIn("`embedding-v4.env.example`", ROLLBACK_README.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            prod_env = tmp / "memory-v2.env"
            prod_env.write_text(
                "ES_URL=https://127.0.0.1:9200\nEMBEDDING_MODEL=voyage-3-large\nEMBEDDING_DIMENSIONS=512\n"
                "FACT_INDEX=memory-fact\nALL_ALIAS=memory-all\n",
                encoding="utf-8",
            )
            merged = _simulate_systemd_env(
                V2_PY_UNIT,
                {"/opt/es-memory/memory-v2.env": prod_env, "/opt/es-memory/embedding-v4.env": EMBEDDING_V4_EXAMPLE},
            )
            res = subprocess.run(
                [str(VERIFY_SESSIONS), "check-v4-env"],
                env={**os.environ, **merged},
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout)
            self.assertEqual(_parse_systemd_env_file(EMBEDDING_V4_EXAMPLE), vs.EXPECTED_V4_ENV)

class TestVerifySessions(unittest.TestCase):
    def test_f2_single_shard_required(self):
        """F2: mark-cut and list-writes must query GET <index>/_settings and refuse unless number_of_shards == 1."""
        shards_state = {"n": "3"}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.endswith("/_settings"):
                    idx = self.path.strip("/").split("/")[0]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps({idx: {"settings": {"index": {"number_of_shards": shards_state["n"]}}}}).encode()
                    )
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {"hits": {"hits": [{"_id": "sk_a", "_seq_no": 42, "_source": {"session_key": "sk_a"}, "sort": [42]}]}}
                    ).encode()
                )

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                base = f"http://127.0.0.1:{srv.server_port}"
                t_cut = tmp / "t_cut.jsonl"
                j = tmp / "journal.jsonl"
                j.write_text(
                    json.dumps({"ts": "2026-12-21T00:00:01Z", "proc": "server", "session_key": "sk_srv"}) + "\n",
                    encoding="utf-8",
                )
                # 3 shards -> mark-cut MUST REFUSE
                p_mc_3 = subprocess.run(
                    [str(VERIFY_SESSIONS), "mark-cut", "--es-url", base, "--t-cut-file", str(t_cut)],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(p_mc_3.returncode, 0, "mark-cut must refuse 3-shard index")
                self.assertIn("shard", p_mc_3.stderr.lower())

                # 3 shards -> list-writes MUST REFUSE
                p_lw_3 = subprocess.run(
                    [
                        str(VERIFY_SESSIONS),
                        "list-writes",
                        "--since",
                        "2026-12-21T00:00:00Z",
                        "--journal",
                        str(j),
                        "--es-url",
                        base,
                        "--seq-cut",
                        "10",
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(p_lw_3.returncode, 0, "list-writes must refuse 3-shard index")
                self.assertIn("shard", p_lw_3.stderr.lower())

                # 1 shard -> mark-cut records shards=1 and list-writes succeeds with shards=1
                shards_state["n"] = "1"
                p_mc_1 = subprocess.run(
                    [str(VERIFY_SESSIONS), "mark-cut", "--es-url", base, "--t-cut-file", str(t_cut)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p_mc_1.returncode, 0, p_mc_1.stderr)
                rec = json.loads(p_mc_1.stdout)
                self.assertEqual(rec.get("shards"), 1)
                self.assertEqual(rec.get("seq_cut"), 42)
                file_rec = json.loads(t_cut.read_text(encoding="utf-8").strip())
                self.assertEqual(file_rec.get("shards"), 1)

                p_lw_1 = subprocess.run(
                    [
                        str(VERIFY_SESSIONS),
                        "list-writes",
                        "--since",
                        "2026-12-21T00:00:00Z",
                        "--journal",
                        str(j),
                        "--es-url",
                        base,
                        "--seq-cut",
                        "10",
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p_lw_1.returncode, 0, p_lw_1.stderr)
                self.assertEqual(json.loads(p_lw_1.stdout).get("shards"), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_no_password_in_argv_or_url_userinfo_and_mark_cut_errors(self):
        """Findings 8 & 15: reject --es-password on all subcommands and userinfo in --es-url; mark-cut fails on empty/404/no hits."""
        parser = vs.build_parser()
        for argv in (
            ["mark-cut", "--es-password", "secret"],
            ["list-writes", "--since", "2026-12-21T00:00:00Z", "--es-password", "secret"],
            [
                "extract-memory-docs",
                "--since",
                "2026-12-21T00:00:00Z",
                "--es-url",
                "http://127.0.0.1:1",
                "--es-password",
                "secret",
            ],
        ):
            with self.subTest(argv=argv), self.assertRaises(SystemExit):
                parser.parse_args(argv)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            clean_env = {k: v for k, v in os.environ.items() if k != "ES_URL"}
            p_empty = subprocess.run(
                [str(VERIFY_SESSIONS), "mark-cut", "--t-cut-file", str(tmp / "t.jsonl")],
                env=clean_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_empty.returncode, 1)

            mode = {"resp": "404", "hits": 0}

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):
                    if self.path.endswith("/_settings"):
                        if mode["resp"] == "404":
                            self.send_response(404)
                            self.end_headers()
                            return
                        idx = self.path.strip("/").split("/")[0]
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({idx: {"settings": {"index": {"number_of_shards": "1"}}}}).encode())
                        return
                    self.send_response(404)
                    self.end_headers()

                def do_POST(self):
                    mode["hits"] += 1
                    length = int(self.headers.get("Content-Length", "0"))
                    _ = self.rfile.read(length)
                    if mode["resp"] == "404":
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    if mode["resp"] == "empty":
                        self.wfile.write(json.dumps({"hits": {"hits": []}}).encode())
                    else:
                        self.wfile.write(json.dumps({"hits": {"hits": [{"_id": "sk_a", "_seq_no": 42}]}}).encode())

                def log_message(self, *args):
                    pass

            srv = HTTPServer(("127.0.0.1", 0), Handler)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{srv.server_port}"
                t_cut = tmp / "t_cut.jsonl"
                p404 = subprocess.run(
                    [str(VERIFY_SESSIONS), "mark-cut", "--es-url", base, "--t-cut-file", str(t_cut)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p404.returncode, 1)
                mode["resp"] = "empty"
                p0 = subprocess.run(
                    [str(VERIFY_SESSIONS), "mark-cut", "--es-url", base, "--t-cut-file", str(t_cut)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p0.returncode, 1)
                mode["resp"] = "ok"
                before_hits = mode["hits"]
                p_url = subprocess.run(
                    [
                        str(VERIFY_SESSIONS),
                        "mark-cut",
                        "--es-url",
                        f"http://elastic:leaked-pass@127.0.0.1:{srv.server_port}",
                        "--t-cut-file",
                        str(t_cut),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(p_url.returncode, 0)
                self.assertEqual(mode["hits"], before_hits)
                self.assertNotIn("leaked-pass", p_url.stdout + p_url.stderr)

                pok = subprocess.run(
                    [str(VERIFY_SESSIONS), "mark-cut", "--stage", "S2", "--es-url", base, "--t-cut-file", str(t_cut)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(pok.returncode, 0, pok.stderr)
                rec = json.loads(pok.stdout)
                self.assertEqual(rec["seq_cut"], 42)
                self.assertEqual(rec["stage"], "S2")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_list_writes_requires_seq_no_union_and_uses_first_t_cut_line(self):
        """Findings 4, 5, 6, 7: list-writes must not silently skip _seq_no union; reads seq_cut from first t_cut line."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            j = tmp / "journal.jsonl"
            j.write_text(
                "\n".join(
                    [
                        json.dumps({"ts": "2026-12-21T00:00:01+00:00", "proc": "server", "session_key": "sk_srv"}),
                        json.dumps({"ts": "2026-12-21T00:00:02Z", "proc": "maint", "session_key": "sk_mnt"}),
                        json.dumps({"ts": "2026-12-21T00:00:03Z", "proc": "session-maint", "session_key": "sk_wrong"}),
                        json.dumps({"ts": "2026-12-20T23:59:59Z", "proc": "server", "session_key": "sk_old"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            clean_env = {k: v for k, v in os.environ.items() if k != "ES_URL"}

            p_miss = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "list-writes",
                    "--since",
                    "2026-12-21T00:00:00Z",
                    "--journal",
                    str(tmp / "missing.jsonl"),
                    "--journal-only",
                ],
                env=clean_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_miss.returncode, 0)

            p_bad = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "list-writes",
                    "--since",
                    "not-a-timestamp",
                    "--journal",
                    str(j),
                    "--journal-only",
                ],
                env=clean_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_bad.returncode, 0)

            p_skip = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "list-writes",
                    "--since",
                    "2026-12-21T00:00:00Z",
                    "--journal",
                    str(j),
                    "--t-cut-file",
                    str(tmp / "absent-t-cut.jsonl"),
                ],
                env=clean_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_skip.returncode, 1)

            p_jonly = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "list-writes",
                    "--since",
                    "2026-12-21T00:00:00Z",
                    "--journal",
                    str(j),
                    "--journal-only",
                ],
                env=clean_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_jonly.returncode, 0, p_jonly.stderr)
            out_jonly = json.loads(p_jonly.stdout)
            self.assertEqual(out_jonly["session_keys"], ["sk_mnt", "sk_srv"])
            self.assertFalse(out_jonly["es_checked"])

            t_cut = tmp / "t_cut.jsonl"
            t_cut.write_text(
                json.dumps({"ts": "2026-12-21T00:00:00Z", "stage": "S2", "seq_cut": 10})
                + "\n"
                + json.dumps({"ts": "2026-12-21T01:00:00Z", "stage": "S2", "seq_cut": 99})
                + "\n",
                encoding="utf-8",
            )
            seen_queries: list[dict] = []
            seen_paths: list[str] = []

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):
                    if self.path.endswith("/_settings"):
                        idx = self.path.strip("/").split("/")[0]
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({idx: {"settings": {"index": {"number_of_shards": "1"}}}}).encode())
                        return
                    self.send_response(404)
                    self.end_headers()

                def do_POST(self):
                    length = int(self.headers.get("Content-Length", "0"))
                    body = json.loads(self.rfile.read(length).decode())
                    seen_queries.append(body)
                    seen_paths.append(self.path)
                    sa = body.get("search_after")
                    if sa is None:
                        hits = [{"_id": "sk_es1", "_source": {"session_key": "sk_es1"}, "sort": [11]}]
                    elif sa == [11]:
                        hits = [{"_id": "sk_es2", "_source": {"session_key": "sk_es2"}, "sort": [12]}]
                    else:
                        hits = []
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"hits": {"hits": hits}}).encode())

                def log_message(self, *args):
                    pass

            srv = HTTPServer(("127.0.0.1", 0), Handler)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                p_union = subprocess.run(
                    [
                        str(VERIFY_SESSIONS),
                        "list-writes",
                        "--since",
                        "2026-12-21T00:00:00Z",
                        "--journal",
                        str(j),
                        "--t-cut-file",
                        str(t_cut),
                        "--es-url",
                        f"http://127.0.0.1:{srv.server_port}",
                        "--limit",
                        "1",
                    ],
                    env=clean_env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p_union.returncode, 0, p_union.stderr)
                out = json.loads(p_union.stdout)
                self.assertTrue(out["es_checked"])
                self.assertEqual(out["seq_cut"], 10)
                self.assertEqual(out["session_keys"], ["sk_es1", "sk_es2", "sk_mnt", "sk_srv"])
                self.assertEqual(seen_paths[0], "/memory-session-v4/_search")
                self.assertEqual(seen_queries[0]["query"], {"range": {"_seq_no": {"gt": 10}}})
            finally:
                srv.shutdown()
                srv.server_close()

    def test_f1_check_source_skip_empty(self):
        """F1: check-source reports skipped count and exits 1 when checked==0 unless --allow-empty."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            f1 = tmp / "s1.jsonl"
            f1.write_bytes(b'{"a":1}\n' * 4)
            st1 = os.lstat(f1)
            state_file = tmp / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "files": {
                            str(f1): {
                                "session_key": "sk_pro",
                                "dev": st1.st_dev,
                                "inode": st1.st_ino,
                                "offset": st1.st_size,
                                "generation": 0,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            baseline_file = tmp / "baseline.json"
            baseline_file.write_text(
                json.dumps(
                    {
                        "sk_pro": {
                            "host": "pro-dev",
                            "jsonl_path": str(f1),
                            "archived": True,
                            "archive_complete": True,
                            "archive_chunks": [{"generation": 0, "offset": 0, "end_offset": st1.st_size}],
                        },
                        "sk_other": {
                            "host": "mini",
                            "jsonl_path": "/nonexistent/other.jsonl",
                            "archived": True,
                            "archive_complete": True,
                            "archive_chunks": [],
                        },
                    }
                ),
                encoding="utf-8",
            )
            share_dir = tmp / "share"
            (share_dir / "ccs").mkdir(parents=True)
            shutil.copy2(REPO_REDACT, share_dir / "ccs" / "session_redact.py")
            hmac_key = tmp / "hmac.key"
            hmac_key.write_text("test-hmac-key-f1\n", encoding="utf-8")

            # 1. Empty writes list -> FAILS without --allow-empty, PASSES with --allow-empty
            w_empty = tmp / "w_empty.json"
            w_empty.write_text(json.dumps({"session_keys": []}), encoding="utf-8")
            p_e = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "check-source",
                    str(w_empty),
                    "--baseline",
                    str(baseline_file),
                    "--state-file",
                    str(state_file),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_e.returncode, 1, f"empty writes list must exit 1: {p_e.stdout}")
            out_e = json.loads(p_e.stdout)
            self.assertEqual(out_e["checked"], 0)
            self.assertEqual(out_e["skipped"], 0)

            p_e_ok = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "check-source",
                    str(w_empty),
                    "--baseline",
                    str(baseline_file),
                    "--state-file",
                    str(state_file),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                    "--allow-empty",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_e_ok.returncode, 0, p_e_ok.stdout)

            # 2. All skipped by --host neo -> checked==0, skipped==2 -> FAILS without --allow-empty
            w_both = tmp / "w_both.json"
            w_both.write_text(json.dumps({"session_keys": ["sk_pro", "sk_other"]}), encoding="utf-8")
            p_all_skip = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "check-source",
                    str(w_both),
                    "--baseline",
                    str(baseline_file),
                    "--state-file",
                    str(state_file),
                    "--host",
                    "neo",
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_all_skip.returncode, 1, f"all-skipped must exit 1: {p_all_skip.stdout}")
            out_as = json.loads(p_all_skip.stdout)
            self.assertEqual(out_as["checked"], 0)
            self.assertEqual(out_as["skipped"], 2)

            # 3. Partial skip (--host pro-dev): checked==1, skipped==1, checked+skipped==2 -> PASSES
            p_part = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "check-source",
                    str(w_both),
                    "--baseline",
                    str(baseline_file),
                    "--state-file",
                    str(state_file),
                    "--host",
                    "pro-dev",
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_part.returncode, 0, f"{p_part.stdout} {p_part.stderr}")
            out_p = json.loads(p_part.stdout)
            self.assertEqual(out_p["checked"], 1)
            self.assertEqual(out_p["skipped"], 1)

    def test_f9_masked_sha_checked_gate(self):
        """F9: check-source emits masked_sha_checked + skip reason, fails when skipped unless --allow-unmasked."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            share_dir = tmp / "share"
            (share_dir / "ccs").mkdir(parents=True)
            shutil.copy2(REPO_REDACT, share_dir / "ccs" / "session_redact.py")
            hmac_key = tmp / "hmac.key"
            hmac_key.write_text("test-hmac-key-f9\n", encoding="utf-8")

            main_f = tmp / "s1.jsonl"
            main_f.write_bytes(b'{"a":1}\n' * 5)
            st = os.lstat(main_f)
            tr_dir = tmp / "s1" / "tool-results"
            tr_dir.mkdir(parents=True)
            raw_content = b"secret token ghp_0123456789abcdef0123456789abcdef0123 here"
            (tr_dir / "t1.txt").write_bytes(raw_content)
            raw_sha = hashlib.sha256(raw_content).hexdigest()

            state_file = tmp / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "files": {
                            str(main_f): {
                                "session_key": "sk_1",
                                "dev": st.st_dev,
                                "inode": st.st_ino,
                                "offset": st.st_size,
                                "generation": 0,
                                "blobs": {"t1.txt": raw_sha},
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            baseline_file = tmp / "baseline.json"
            baseline_file.write_text(
                json.dumps(
                    {
                        "sk_1": {
                            "host": "pro-dev",
                            "jsonl_path": str(main_f),
                            "archived": True,
                            "archive_complete": True,
                            "redact_version": "r1",
                            "archive_chunks": [
                                {"generation": 0, "offset": 0, "end_offset": st.st_size},
                                {"name": "t1.txt", "sha256": "0" * 64, "bytes": len(raw_content)},
                            ],
                        }
                    }
                ),
                encoding="utf-8",
            )
            writes_file = tmp / "writes.json"
            writes_file.write_text(json.dumps({"session_keys": ["sk_1"]}), encoding="utf-8")

            # Missing share-dir -> MUST FAIL exit 1 with masked_sha_checked=False and skip reason
            p_no_red = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "check-source",
                    str(writes_file),
                    "--baseline",
                    str(baseline_file),
                    "--state-file",
                    str(state_file),
                    "--share-dir",
                    str(tmp / "no-share"),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_no_red.returncode, 1, f"skipped masked sha must exit 1: {p_no_red.stdout}")
            out_nr = json.loads(p_no_red.stdout)
            self.assertFalse(out_nr["masked_sha_checked"])
            self.assertTrue(out_nr.get("masked_sha_skip_reason"))

            # With --share-dir + --hmac-key-file -> masked_sha_checked=True and detects sha256 mismatch
            p_red = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "check-source",
                    str(writes_file),
                    "--baseline",
                    str(baseline_file),
                    "--state-file",
                    str(state_file),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_red.returncode, 0, f"{p_red.stdout} {p_red.stderr}")
            out_r = json.loads(p_red.stdout)
            self.assertTrue(out_r["masked_sha_checked"])
            self.assertIsNone(out_r.get("masked_sha_skip_reason"))
            self.assertEqual(len(out_r["sha256_mismatches"]), 1)
            self.assertEqual(out_r["sha256_mismatches"][0]["name"], "t1.txt")

    def test_f10_subagent_and_blob_raw_sha(self):
        """F10: subagent without state.json entry and blobs with missing file or raw sha mismatch fail."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # Case A: subagent file exists on disk, but is missing from state.json
            m1 = tmp / "s1.jsonl"
            m1.write_bytes(b'{"a":1}\n' * 5)
            st1 = os.lstat(m1)
            sub_dir = tmp / "s1" / "subagents"
            sub_dir.mkdir(parents=True)
            (sub_dir / "agent-subX.jsonl").write_bytes(b'{"s":1}\n' * 5)

            # Case B: state.json blobs references a file whose raw sha mismatches on disk
            m2 = tmp / "s2.jsonl"
            m2.write_bytes(b'{"a":2}\n' * 5)
            st2 = os.lstat(m2)
            tr2 = tmp / "s2" / "tool-results"
            tr2.mkdir(parents=True)
            (tr2 / "b1.txt").write_bytes(b"changed content")

            # Case C: state.json blobs references a file missing from disk
            m3 = tmp / "s3.jsonl"
            m3.write_bytes(b'{"a":3}\n' * 5)
            st3 = os.lstat(m3)

            state_file = tmp / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "files": {
                            str(m1): {"session_key": "sk_sub_no_state", "dev": st1.st_dev, "inode": st1.st_ino, "offset": st1.st_size, "generation": 0},
                            str(m2): {
                                "session_key": "sk_blob_raw_mismatch",
                                "dev": st2.st_dev,
                                "inode": st2.st_ino,
                                "offset": st2.st_size,
                                "generation": 0,
                                "blobs": {"b1.txt": "f" * 64},
                            },
                            str(m3): {
                                "session_key": "sk_blob_missing",
                                "dev": st3.st_dev,
                                "inode": st3.st_ino,
                                "offset": st3.st_size,
                                "generation": 0,
                                "blobs": {"gone.txt": "e" * 64},
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            baseline_file = tmp / "baseline.json"
            baseline_file.write_text(
                json.dumps(
                    {
                        "sk_sub_no_state": {
                            "host": "pro-dev",
                            "jsonl_path": str(m1),
                            "archived": True,
                            "archive_complete": True,
                            "archive_chunks": [
                                {"generation": 0, "offset": 0, "end_offset": st1.st_size},
                                {"generation": 0, "agent_id": "subX", "offset": 0, "end_offset": 10},
                            ],
                        },
                        "sk_blob_raw_mismatch": {
                            "host": "pro-dev",
                            "jsonl_path": str(m2),
                            "archived": True,
                            "archive_complete": True,
                            "archive_chunks": [
                                {"generation": 0, "offset": 0, "end_offset": st2.st_size},
                                {"name": "b1.txt", "sha256": "0" * 64, "bytes": 15},
                            ],
                        },
                        "sk_blob_missing": {
                            "host": "pro-dev",
                            "jsonl_path": str(m3),
                            "archived": True,
                            "archive_complete": True,
                            "archive_chunks": [{"generation": 0, "offset": 0, "end_offset": st3.st_size}],
                        },
                    }
                ),
                encoding="utf-8",
            )
            share_dir = tmp / "share"
            (share_dir / "ccs").mkdir(parents=True)
            shutil.copy2(REPO_REDACT, share_dir / "ccs" / "session_redact.py")
            hmac_key = tmp / "hmac.key"
            hmac_key.write_text("test-hmac-key-f10\n", encoding="utf-8")
            writes_file = tmp / "writes.json"
            writes_file.write_text(
                json.dumps({"session_keys": ["sk_sub_no_state", "sk_blob_raw_mismatch", "sk_blob_missing"]}),
                encoding="utf-8",
            )
            p = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "check-source",
                    str(writes_file),
                    "--baseline",
                    str(baseline_file),
                    "--state-file",
                    str(state_file),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p.returncode, 1, p.stdout)
            out = json.loads(p.stdout)
            self.assertEqual(
                sorted(out["missing_source"]),
                ["sk_blob_missing", "sk_blob_raw_mismatch", "sk_sub_no_state"],
            )
            self.assertIn("subagent_state_entry_missing:subX", out["reasons"]["sk_sub_no_state"])
            self.assertTrue(any("raw_sha" in r for r in out["reasons"]["sk_blob_raw_mismatch"]))
            self.assertTrue(any("missing" in r for r in out["reasons"]["sk_blob_missing"]))

    def test_check_source_runs_standalone_without_journal_and_detects_missing_sources(self):
        """Finding 6: --check-source must run on source hosts without journal and detect missing/mismatched files."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            proj = tmp / "proj"
            proj.mkdir()

            def _make_session_file(name: str, content: bytes) -> tuple[Path, os.stat_result]:
                p = proj / f"{name}.jsonl"
                p.write_bytes(content)
                return p, os.lstat(p)

            ok_main, ok_st = _make_session_file("sess-ok", b'{"a":1}\n' * 20)
            ok_sub_dir = proj / "sess-ok" / "subagents"
            ok_sub_dir.mkdir(parents=True)
            ok_sub = ok_sub_dir / "agent-sub1.jsonl"
            ok_sub.write_bytes(b'{"b":2}\n' * 10)
            ok_sub_st = os.lstat(ok_sub)
            ok_tr_dir = proj / "sess-ok" / "tool-results"
            ok_tr_dir.mkdir(parents=True)
            ok_tr = ok_tr_dir / "t1.txt"
            ok_tr_bytes = b"clean tool output"
            ok_tr.write_bytes(ok_tr_bytes)
            ok_tr_raw_sha = hashlib.sha256(ok_tr_bytes).hexdigest()

            del_path = proj / "sess-deleted.jsonl"
            rew_main, rew_st = _make_session_file("sess-rewritten", b'{"r":1}\n' * 10)
            tr_main, tr_st = _make_session_file("sess-truncated", b'{"t":1}\n')
            ms_main, ms_st = _make_session_file("sess-missing-side", b'{"m":1}\n' * 10)

            mb_main, mb_st = _make_session_file("sess-missing-blob-in-b", b'{"k":1}\n' * 10)
            mb_tr_dir = proj / "sess-missing-blob-in-b" / "tool-results"
            mb_tr_dir.mkdir(parents=True)
            mb_tr = mb_tr_dir / "t2.txt"
            mb_tr_bytes = b"side file omitted on server"
            mb_tr.write_bytes(mb_tr_bytes)
            mb_tr_raw_sha = hashlib.sha256(mb_tr_bytes).hexdigest()

            cg_main, cg_st = _make_session_file("sess-cursor", b'{"c":1}\n' * 10)

            state = {
                "version": 1,
                "files": {
                    str(ok_main): {
                        "session_key": "sk_ok",
                        "dev": ok_st.st_dev,
                        "inode": ok_st.st_ino,
                        "offset": ok_st.st_size,
                        "generation": 0,
                        "blobs": {"t1.txt": ok_tr_raw_sha},
                    },
                    str(ok_sub): {
                        "session_key": "sk_ok",
                        "dev": ok_sub_st.st_dev,
                        "inode": ok_sub_st.st_ino,
                        "offset": ok_sub_st.st_size,
                        "generation": 0,
                    },
                    str(del_path): {"session_key": "sk_deleted", "dev": 1, "inode": 2, "offset": 100, "generation": 0},
                    str(rew_main): {
                        "session_key": "sk_rewritten",
                        "dev": rew_st.st_dev,
                        "inode": rew_st.st_ino + 99999,
                        "offset": rew_st.st_size,
                        "generation": 0,
                    },
                    str(tr_main): {"session_key": "sk_truncated", "dev": tr_st.st_dev, "inode": tr_st.st_ino, "offset": tr_st.st_size, "generation": 0},
                    str(ms_main): {"session_key": "sk_missing_side", "dev": ms_st.st_dev, "inode": ms_st.st_ino, "offset": ms_st.st_size, "generation": 0},
                    str(mb_main): {
                        "session_key": "sk_missing_blob_in_b",
                        "dev": mb_st.st_dev,
                        "inode": mb_st.st_ino,
                        "offset": mb_st.st_size,
                        "generation": 0,
                        "blobs": {"t2.txt": mb_tr_raw_sha},
                    },
                    str(cg_main): {"session_key": "sk_cursor_gt_zero", "dev": cg_st.st_dev, "inode": cg_st.st_ino, "offset": 50, "generation": 0},
                },
            }
            state_file = tmp / "state.json"
            state_file.write_text(json.dumps(state), encoding="utf-8")

            baseline = {
                "sk_ok": {
                    "host": "pro-dev",
                    "jsonl_path": str(ok_main),
                    "archived": True,
                    "archive_complete": True,
                    "redact_version": "r1",
                    "unreadable": False,
                    "archive_chunks": [
                        {"generation": 0, "offset": 0, "end_offset": ok_st.st_size},
                        {"generation": 0, "agent_id": "sub1", "offset": 0, "end_offset": ok_sub_st.st_size},
                        {"name": "t1.txt", "sha256": ok_tr_raw_sha, "bytes": len(ok_tr_bytes)},
                    ],
                },
                "sk_deleted": {
                    "host": "pro-dev",
                    "jsonl_path": str(del_path),
                    "archived": True,
                    "archive_complete": True,
                    "unreadable": True,
                    "archive_chunks": [{"generation": 0, "offset": 0, "end_offset": 100}],
                },
                "sk_rewritten": {
                    "host": "pro-dev",
                    "jsonl_path": str(rew_main),
                    "archived": True,
                    "archive_complete": True,
                    "unreadable": True,
                    "archive_chunks": [{"generation": 0, "offset": 0, "end_offset": 10}],
                },
                "sk_truncated": {
                    "host": "pro-dev",
                    "jsonl_path": str(tr_main),
                    "archived": True,
                    "archive_complete": True,
                    "unreadable": True,
                    "archive_chunks": [{"generation": 0, "offset": 0, "end_offset": 9999}],
                },
                "sk_missing_side": {
                    "host": "pro-dev",
                    "jsonl_path": str(ms_main),
                    "archived": True,
                    "archive_complete": True,
                    "unreadable": True,
                    "archive_chunks": [
                        {"generation": 0, "offset": 0, "end_offset": 10},
                        {"name": "gone.txt", "sha256": "0" * 64, "bytes": 5},
                    ],
                },
                "sk_missing_blob_in_b": {
                    "host": "pro-dev",
                    "jsonl_path": str(mb_main),
                    "archived": True,
                    "archive_complete": True,
                    "unreadable": False,
                    "archive_chunks": [{"generation": 0, "offset": 0, "end_offset": 10}],
                },
                "sk_cursor_gt_zero": {
                    "host": "pro-dev",
                    "jsonl_path": str(cg_main),
                    "archived": False,
                    "archive_complete": False,
                    "unreadable": False,
                    "archive_chunks": [],
                },
            }
            baseline_file = tmp / "baseline.json"
            baseline_file.write_text(json.dumps(baseline), encoding="utf-8")
            writes_file = tmp / "writes.json"
            writes_file.write_text(json.dumps({"session_keys": sorted(baseline.keys())}), encoding="utf-8")

            share_dir = tmp / "share"
            (share_dir / "ccs").mkdir(parents=True)
            shutil.copy2(REPO_REDACT, share_dir / "ccs" / "session_redact.py")
            hmac_key = tmp / "hmac.key"
            hmac_key.write_text("source-check-key\n", encoding="utf-8")

            clean_env = {k: v for k, v in os.environ.items() if k not in ("ES_URL", "SESSION_WRITE_JOURNAL")}
            p = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "--check-source",
                    str(writes_file),
                    "--baseline",
                    str(baseline_file),
                    "--state-file",
                    str(state_file),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                env=clean_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p.returncode, 1, f"{p.stdout} {p.stderr}")
            out = json.loads(p.stdout)
            self.assertEqual(out["checked"], 7)
            self.assertEqual(
                sorted(out["missing_source"]),
                ["sk_deleted", "sk_missing_side", "sk_rewritten", "sk_truncated"],
            )
            self.assertEqual(sorted(out["resend_candidates"]), ["sk_cursor_gt_zero", "sk_missing_blob_in_b"])
            self.assertEqual(out["ok_no_action"], ["sk_ok"])

            ok_writes = tmp / "writes_ok.json"
            ok_writes.write_text(json.dumps({"session_keys": ["sk_ok"]}), encoding="utf-8")
            p_ok = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "--check-source",
                    str(ok_writes),
                    "--baseline",
                    str(baseline_file),
                    "--state-file",
                    str(state_file),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                env=clean_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_ok.returncode, 0, f"{p_ok.stdout} {p_ok.stderr}")
            out_ok = json.loads(p_ok.stdout)
            self.assertEqual(out_ok["missing_source"], [])
            self.assertEqual(out_ok["ok_no_action"], ["sk_ok"])

    def test_extract_memory_docs_follows_derived_from_and_promoted_to_chains(self):
        """Findings 2 & 7: extract-memory-docs queries written_at/superseded_at AND follows derived_from/promoted_to transitively."""
        since = "2026-12-21T00:00:00Z"
        store = {
            "memory-fact-v4": [
                {"_id": "f_new", "_source": {"provenance": {"written_at": "2026-12-21T01:00:00Z"}, "memory_type": "fact"}},
                {
                    "_id": "f_sup",
                    "_source": {
                        "provenance": {"written_at": "2026-12-10T00:00:00Z"},
                        "superseded_at": "2026-12-21T02:00:00Z",
                        "superseded_by": "forget",
                        "memory_type": "fact",
                    },
                },
                {
                    "_id": "f_derived_1",
                    "_source": {"provenance": {"written_at": "2026-12-15T00:00:00Z"}, "derived_from": ["f_sup"], "memory_type": "fact"},
                },
                {
                    "_id": "f_derived_2",
                    "_source": {"provenance": {"written_at": "2026-12-16T00:00:00Z"}, "derived_from": ["f_derived_1"], "memory_type": "fact"},
                },
                {"_id": "f_unrelated", "_source": {"provenance": {"written_at": "2026-12-01T00:00:00Z"}, "memory_type": "fact"}},
            ],
            "memory-knowledge-v4": [],
            "memory-episode-v4": [
                {
                    "_id": "ep_promoted",
                    "_source": {"provenance": {"written_at": "2026-12-11T00:00:00Z"}, "promoted_to": "f_new", "memory_type": "episode"},
                }
            ],
        }
        seen_bodies: list[dict] = []

        def _matches(doc: dict, q: dict) -> bool:
            src = doc["_source"]
            for clause in q.get("bool", {}).get("should", []):
                if "range" in clause:
                    for field, cond in clause["range"].items():
                        val = src.get("provenance", {}).get("written_at") if field == "provenance.written_at" else src.get(field)
                        if val is not None and val >= cond["gte"]:
                            return True
                if "terms" in clause:
                    for field, vals in clause["terms"].items():
                        target = set(vals)
                        fv = src.get(field)
                        if isinstance(fv, list) and any(x in target for x in fv):
                            return True
                        if isinstance(fv, str) and fv in target:
                            return True
            return False

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode())
                seen_bodies.append(body)
                idx = self.path.strip("/").split("/")[0]
                if idx not in store:
                    self.send_response(404)
                    self.end_headers()
                    return
                matched = [d for d in store[idx] if _matches(d, body["query"])]
                matched.sort(key=lambda d: d["_id"])
                sa = body.get("search_after")
                if sa is not None:
                    matched = [d for d in matched if d["_id"] > sa[-1]]
                size = int(body.get("size", 500))
                page = [
                    {
                        "_id": d["_id"],
                        "_source": d["_source"],
                        "sort": [d["_source"].get("provenance", {}).get("written_at", ""), d["_id"]],
                    }
                    for d in matched[:size]
                ]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"hits": {"hits": page}}).encode())

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            p = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "extract-memory-docs",
                    "--since",
                    since,
                    "--es-url",
                    f"http://127.0.0.1:{srv.server_port}",
                    "--limit",
                    "1",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            ids = sorted(d["_id"] for d in out["docs"])
            self.assertEqual(ids, ["ep_promoted", "f_derived_1", "f_derived_2", "f_new", "f_sup"])
            by_id = {d["_id"]: d for d in out["docs"]}
            self.assertEqual(by_id["f_sup"].get("superseded_by"), "forget")
            all_queries = json.dumps(seen_bodies)
            self.assertIn("provenance.written_at", all_queries)
            self.assertIn("superseded_at", all_queries)
            self.assertIn("derived_from", all_queries)
            self.assertIn("promoted_to", all_queries)
            self.assertNotIn("created_at", all_queries)

            p404 = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "extract-memory-docs",
                    "--since",
                    since,
                    "--es-url",
                    f"http://127.0.0.1:{srv.server_port}",
                    "--indices",
                    "missing-idx",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p404.returncode, 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_f17_check_hold_negatives(self):
        """F17 / Finding 12: check-hold happy path plus one negative test per check."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            h = _make_check_hold_harness(tmp)
            cmd = [
                str(VERIFY_SESSIONS),
                "check-hold",
                "--hold-pid-file",
                str(h["pid_file"]),
                "--maint-lock",
                h["maint_lock"],
            ]

            def assert_fails(expected: str, msg: str) -> None:
                res = subprocess.run(cmd, env=h["env"], capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0, msg)
                failures = json.loads(res.stdout)["failures"]
                self.assertTrue(any(expected in f for f in failures), f"{msg}: {expected!r} not in {failures}")

            # 0. Happy path
            p_ok = subprocess.run(cmd, env=h["env"], capture_output=True, text=True)
            self.assertEqual(p_ok.returncode, 0, f"{p_ok.stdout} {p_ok.stderr}")
            self.assertTrue(json.loads(p_ok.stdout)["ok"])

            # 1. Wrong proxy upstream (:18010 instead of :8010)
            h["proxy_env_file"].write_bytes(b"UPSTREAM_SESSIONS_URL=http://127.0.0.1:18010/memory\0")
            assert_fails(
                "proxy effective sessions upstream is 'http://127.0.0.1:18010/memory', "
                "expected http://127.0.0.1:8010/memory",
                "wrong proxy upstream must fail",
            )
            h["proxy_env_file"].write_bytes(
                b"UPSTREAM_URL=http://127.0.0.1:8010/memory\0UPSTREAM_SESSIONS_URL=http://127.0.0.1:8010/memory\0"
            )

            # 2. Maint service is activating / active
            for bad_st in ("activating", "active"):
                h["write_state"](maint_active=bad_st)
                assert_fails(f"memory-session-maint.service is still {bad_st}", f"maint {bad_st} must fail")
            h["write_state"]()

            # 3. Missing hold pid file
            h["pid_file"].unlink()
            assert_fails(f"missing hold pid file: {h['pid_file']}", "missing hold pid file must fail")

            # 4. Mismatched hold PPID
            h["pid_file"].write_text(f"{h['child_pid']}\n", encoding="utf-8")
            h["child_stat"].write_text(f"{h['child_pid']} (sleep) S 99999 1 1\n", encoding="utf-8")
            assert_fails(
                f"hold pid {h['child_pid']} ppid 99999 != MainPID {h['hold_pid']}", "mismatched hold PPID must fail"
            )
            h["child_stat"].write_text(f"{h['child_pid']} (sleep) S {h['hold_pid']} 1 1\n", encoding="utf-8")

            # 5a. Blocked FLOCK lock (blocker PID present)
            h["write_state"](
                lslocks={
                    "locks": [
                        {
                            "pid": h["hold_pid"],
                            "type": "FLOCK",
                            "mode": "WRITE",
                            "blocker": 8888,
                            "path": h["maint_lock"],
                        }
                    ]
                }
            )
            lock_failure = f"MainPID {h['hold_pid']} does not hold FLOCK on {h['maint_lock']}"
            assert_fails(lock_failure, "blocked FLOCK (blocker present) must fail")

            # 5b. Blocked FLOCK lock (MODE ends with *)
            h["write_state"](
                lslocks={
                    "locks": [
                        {
                            "pid": h["hold_pid"],
                            "type": "FLOCK",
                            "mode": "WRITE*",
                            "blocker": None,
                            "path": h["maint_lock"],
                        }
                    ]
                }
            )
            assert_fails(lock_failure, "blocked FLOCK (mode*) must fail")

            # 6. Wrong lock holder PID
            h["write_state"](
                lslocks={
                    "locks": [
                        {
                            "pid": 8888,
                            "type": "FLOCK",
                            "mode": "WRITE",
                            "blocker": None,
                            "path": h["maint_lock"],
                        }
                    ]
                }
            )
            assert_fails(lock_failure, "wrong lock holder PID must fail")

            # 7. :18010 still listening
            h["write_state"](
                ss=(
                    "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    f'LISTEN 0      128    127.0.0.1:8010     0.0.0.0:*         users:(("uvicorn",pid={h["server_pid"]},fd=7))\n'
                    'LISTEN 0      128    127.0.0.1:18010    0.0.0.0:*         users:(("ai-memory-serv",pid=9999,fd=8))\n'
                )
            )
            assert_fails("port 18010 is still listening (pids=[9999])", ":18010 listener must fail")

            # 8. :8010 exe is Rust binary
            h["write_state"]()
            h["server_exe"].unlink()
            h["server_exe"].symlink_to(h["rust_bin"])
            assert_fails(
                f":8010 pid {h['server_pid']} exe {str(h['rust_bin'].resolve())!r} != {str(h['real_py'].resolve())!r}",
                ":8010 Rust exe must fail",
            )
            h["server_exe"].unlink()
            h["server_exe"].symlink_to(h["real_py"])

            # 9. :8010 cgroup unit ExecStart is not uvicorn server:app
            h["write_state"](
                server_exec="{ path=/opt/es-memory/bin/current/ai-memory-server ; argv[]=/opt/es-memory/bin/current/ai-memory-server ; ignore_errors=no }"
            )
            assert_fails(
                ":8010 unit memory-mcp-v2.service ExecStart is not uvicorn server:app", ":8010 non-uvicorn unit must fail"
            )

            # 10. Two ExecStart blocks on memory-session-maint.service
            h["write_state"](
                maint_exec=(
                    "{ path=/opt/es-memory/bin/current/ai-memory-session-maint ; "
                    "argv[]=/opt/es-memory/bin/current/ai-memory-session-maint run ; ignore_errors=no } "
                    "{ path=/opt/es-memory/venv/bin/python ; "
                    "argv[]=/opt/es-memory/venv/bin/python /opt/es-memory/app-v2/sessions_maint.py run ; ignore_errors=no }"
                )
            )
            assert_fails(
                "memory-session-maint.service ExecStart must have exactly 1 Python entry", "two maint ExecStart must fail"
            )

    def test_f6_self_check_lock_untested(self):
        """R2-1: self-check never runs a ccs lock subcommand; flock_exclusion is always not_tested."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            share_dir = tmp / "share"
            (share_dir / "ccs").mkdir(parents=True)
            shutil.copy2(REPO_REDACT, share_dir / "ccs" / "session_redact.py")
            pin = "a" * 40
            (share_dir / "DEPLOYED_SHA").write_text(pin + "\n", encoding="utf-8")

            hmac_key = tmp / "hmac.key"
            hmac_key.write_text("super-secret-hmac-key-never-print\n", encoding="utf-8")
            hmac_key.chmod(0o600)

            real_file = tmp / "sample.jsonl"
            real_file.write_text('{"x":1}\n', encoding="utf-8")
            st = os.lstat(real_file)
            argv_log = tmp / "ccs-argv.log"

            # Fake ccs: knows only the subcommands real ccs has; logs every invocation.
            py_ccs = tmp / "ccs-py"
            py_ccs.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                f"open({str(argv_log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            py_ccs.chmod(0o755)

            def run(state: Path, ccs: Path, *extra: str) -> subprocess.CompletedProcess:
                return subprocess.run(
                    [
                        str(VERIFY_SESSIONS),
                        "self-check",
                        "--state-file",
                        str(state),
                        "--ccs-bin",
                        str(ccs),
                        "--share-dir",
                        str(share_dir),
                        "--hmac-key-file",
                        str(hmac_key),
                        *extra,
                    ],
                    capture_output=True,
                    text=True,
                )

            # 1. Empty state.json fails without --allow-empty-state
            sf_empty = tmp / "state-empty.json"
            sf_empty.write_text(json.dumps({"version": 1, "files": {}}), encoding="utf-8")
            p_empty = run(sf_empty, py_ccs, "--skip-lock-test")
            self.assertNotEqual(p_empty.returncode, 0)
            self.assertIn("state.json has 0 entries", " ".join(json.loads(p_empty.stdout)["failures"]))

            # 2. Plan §5.7 mandatory samples: without --skip-lock-test the untested lock fails the run
            sf_good = tmp / "state-good.json"
            sf_good.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "files": {
                            str(tmp / "missing-fields.jsonl"): {"offset": 0, "generation": 0},
                            str(real_file): {
                                "session_key": "sk_1",
                                "dev": st.st_dev,
                                "inode": st.st_ino,
                                "offset": 4,
                                "generation": 0,
                                "unknown_future_key": {"nested": True},
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            p_strict = run(sf_good, py_ccs)
            self.assertEqual(p_strict.returncode, 1, p_strict.stdout)
            out_strict = json.loads(p_strict.stdout)
            self.assertIs(out_strict["ok"], False)
            self.assertEqual(out_strict["checks"]["flock_exclusion"], "not_tested")
            self.assertEqual(out_strict["untested"], ["flock_exclusion"])
            self.assertEqual(
                out_strict["failures"],
                [
                    "flock_exclusion: not_tested (ccs has no non-mutating lock probe; "
                    "pass --skip-lock-test to accept a partial result)"
                ],
            )

            # 3. --skip-lock-test: ok is "partial", untested is top-level, exit 0
            p_skip = run(sf_good, py_ccs, "--skip-lock-test")
            self.assertEqual(p_skip.returncode, 0, f"{p_skip.stdout} {p_skip.stderr}")
            out_skip = json.loads(p_skip.stdout)
            self.assertEqual(out_skip["ok"], "partial")
            self.assertEqual(out_skip["untested"], ["flock_exclusion"])
            self.assertEqual(out_skip["checks"]["flock_exclusion"], "not_tested")
            self.assertEqual(out_skip["engine"], "python")
            self.assertEqual(out_skip["pin"], pin)
            self.assertEqual(out_skip["entries_checked"], 2)
            self.assertNotIn("super-secret-hmac-key-never-print", p_skip.stdout + p_skip.stderr)

            # Sample (c): matching dev & inode with missing offset -> FAILS
            sf_bad_offset = tmp / "state-bad-offset.json"
            sf_bad_offset.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "files": {str(real_file): {"session_key": "sk_1", "dev": st.st_dev, "inode": st.st_ino, "generation": 0}},
                    }
                ),
                encoding="utf-8",
            )
            self.assertNotEqual(run(sf_bad_offset, py_ccs, "--skip-lock-test").returncode, 0)

            # 4. Rust launcher: matching pin + _conformance redact parity -> partial pass; pin mismatch -> FAILS
            rust_bin = share_dir / "bin" / f"ccs-{pin}"
            rust_bin.parent.mkdir(parents=True)
            rust_bin.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                f"open({str(argv_log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
                f"sys.path.insert(0, {str(share_dir / 'ccs')!r})\n"
                "import session_redact\n"
                "if sys.argv[1:4] == ['_conformance', 'redact', '--requests']:\n"
                "    for line in sys.stdin:\n"
                "        req = json.loads(line)\n"
                "        out, counts = session_redact.redact_text(req['input'], b'test-key-not-a-secret')\n"
                "        print(json.dumps({'out': out, 'counts': counts}))\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            rust_bin.chmod(0o755)
            rust_launcher = tmp / "ccs-rust"
            rust_launcher.write_text(f'#!/bin/sh\nexec "{rust_bin}" "$@"\n', encoding="utf-8")
            rust_launcher.chmod(0o755)

            p_rust_ok = run(sf_good, rust_launcher, "--skip-lock-test")
            self.assertEqual(p_rust_ok.returncode, 0, f"{p_rust_ok.stdout} {p_rust_ok.stderr}")
            out_rust = json.loads(p_rust_ok.stdout)
            self.assertEqual(out_rust["engine"], "rust")
            self.assertEqual(out_rust["ok"], "partial")

            (share_dir / "DEPLOYED_SHA").write_text("b" * 40 + "\n", encoding="utf-8")
            self.assertNotEqual(run(sf_good, rust_launcher, "--skip-lock-test").returncode, 0)

            # self-check only ever ran the conformance subcommand; never ingest or a lock mode.
            invoked = argv_log.read_text(encoding="utf-8").splitlines() if argv_log.exists() else []
            self.assertEqual(sorted(set(invoked)), ["_conformance redact --requests"], invoked)


    def test_r2_3_check_hold_ignores_tool_overrides_without_gate(self):
        """R2-3: SS=<fake> (and the other overrides) are ignored unless VERIFY_SESSIONS_TEST=1."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            h = _make_check_hold_harness(tmp)
            fake_marker = tmp / "fake-ss-called"
            marked_ss = tmp / "marked-ss"
            marked_ss.write_text(f"#!/usr/bin/env bash\ntouch {json.dumps(str(fake_marker))}\nexit 0\n", encoding="utf-8")
            marked_ss.chmod(0o755)
            host_marker = tmp / "host-ss-called"
            safe_bin = tmp / "safe_bin"
            safe_bin.mkdir()
            for tool in ("systemctl", "lslocks"):
                (safe_bin / tool).write_text("#!/usr/bin/env bash\nexit 42\n", encoding="utf-8")
                (safe_bin / tool).chmod(0o755)
            (safe_bin / "ss").write_text(
                f"#!/usr/bin/env bash\ntouch {json.dumps(str(host_marker))}\nexit 42\n", encoding="utf-8"
            )
            (safe_bin / "ss").chmod(0o755)
            cmd = [str(VERIFY_SESSIONS), "check-hold", "--no-hold-lock"]

            ungated = dict(h["env"], SS=str(marked_ss), PATH=f"{safe_bin}:{os.environ['PATH']}")
            ungated.pop("VERIFY_SESSIONS_TEST")
            res = subprocess.run(cmd, env=ungated, capture_output=True, text=True)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertFalse(fake_marker.exists(), "SS override honoured without VERIFY_SESSIONS_TEST=1")
            self.assertTrue(host_marker.exists(), "default ss on PATH was not used")
            self.assertIn("ss -ltnp failed", json.loads(res.stdout)["failures"])

            # Positive control: with the gate the same override is used.
            gated = dict(ungated, VERIFY_SESSIONS_TEST="1")
            subprocess.run(cmd, env=gated, capture_output=True, text=True)
            self.assertTrue(fake_marker.exists(), "SS override must be honoured with VERIFY_SESSIONS_TEST=1")

    def test_r2_8_masked_sha_counts_and_redact_version(self):
        """R2-8: masked_sha_compared counts comparisons; redact_version mismatches are errors unless --allow-unmasked."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            share_dir = tmp / "share"
            (share_dir / "ccs").mkdir(parents=True)
            shutil.copy2(REPO_REDACT, share_dir / "ccs" / "session_redact.py")
            hmac_key = tmp / "hmac.key"
            hmac_key.write_text("test-hmac-key-r2-8\n", encoding="utf-8")

            main_f = tmp / "s1.jsonl"
            main_f.write_bytes(b'{"a":1}\n' * 5)
            st = os.lstat(main_f)
            tr_dir = tmp / "s1" / "tool-results"
            tr_dir.mkdir(parents=True)
            raw_content = b"plain tool output"
            (tr_dir / "t1.txt").write_bytes(raw_content)
            raw_sha = hashlib.sha256(raw_content).hexdigest()
            state_file = tmp / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "files": {
                            str(main_f): {
                                "session_key": "sk_1",
                                "dev": st.st_dev,
                                "inode": st.st_ino,
                                "offset": st.st_size,
                                "generation": 0,
                                "blobs": {"t1.txt": raw_sha},
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            writes_file = tmp / "writes.json"
            writes_file.write_text(json.dumps({"session_keys": ["sk_1"]}), encoding="utf-8")

            def run(redact_version, side_files: bool, *extra: str) -> tuple[int, dict]:
                chunks = [{"generation": 0, "offset": 0, "end_offset": st.st_size}]
                if side_files:
                    chunks.append({"name": "t1.txt", "sha256": "0" * 64, "bytes": len(raw_content)})
                rec = {
                    "host": "pro-dev",
                    "jsonl_path": str(main_f),
                    "archived": True,
                    "archive_complete": True,
                    "archive_chunks": chunks,
                }
                if redact_version is not None:
                    rec["redact_version"] = redact_version
                baseline_file = tmp / "baseline.json"
                baseline_file.write_text(json.dumps({"sk_1": rec}), encoding="utf-8")
                res = subprocess.run(
                    [
                        str(VERIFY_SESSIONS),
                        "check-source",
                        str(writes_file),
                        "--baseline",
                        str(baseline_file),
                        "--state-file",
                        str(state_file),
                        "--share-dir",
                        str(share_dir),
                        "--hmac-key-file",
                        str(hmac_key),
                        *extra,
                    ],
                    capture_output=True,
                    text=True,
                )
                return res.returncode, json.loads(res.stdout)

            ruleset = vs._load_session_redact_module(share_dir)[0].RULESET_VERSION

            # Matching redact_version: one comparison ran.
            rc, out = run(ruleset, True)
            self.assertEqual(rc, 0, out)
            self.assertEqual(out["masked_sha_compared"], 1)
            self.assertIs(out["masked_sha_checked"], True)
            self.assertEqual(out["redact_version_mismatches"], [])
            self.assertEqual(len(out["sha256_mismatches"]), 1)

            # Mismatched or absent redact_version: not compared, counted, and an error.
            for bad_version in ("r0", None):
                rc, out = run(bad_version, True)
                self.assertEqual(rc, 1, out)
                self.assertEqual(out["masked_sha_compared"], 0)
                self.assertIs(out["masked_sha_checked"], False)
                self.assertEqual(
                    out["redact_version_mismatches"],
                    [
                        {
                            "session_key": "sk_1",
                            "name": "t1.txt",
                            "baseline_redact_version": bad_version,
                            "ruleset_version": ruleset,
                        }
                    ],
                )
                self.assertIn(
                    f"masked_sha256 not compared for 1 side file(s): baseline redact_version differs from "
                    f"ruleset {ruleset!r}; pass --allow-unmasked to override",
                    out["errors"],
                )
                rc_allow, out_allow = run(bad_version, True, "--allow-unmasked")
                self.assertEqual(rc_allow, 0, out_allow)
                self.assertNotIn("errors", out_allow)

            # No baseline side files: nothing compared, not claimed as checked, not an error.
            rc, out = run(ruleset, False)
            self.assertEqual(out["masked_sha_compared"], 0)
            self.assertIs(out["masked_sha_checked"], False)
            self.assertEqual(out["masked_sha_skip_reason"], "no baseline side file was comparable")

if __name__ == "__main__":
    unittest.main(verbosity=1)
