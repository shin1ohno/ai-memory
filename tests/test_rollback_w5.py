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
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

REPO = Path(__file__).resolve().parent.parent
ROLLBACK_L1 = REPO / "bin/rollback-l1"
VERIFY_SESSIONS = REPO / "bin/verify-sessions"
CANARY_PY_UNIT = REPO / "systemd/memory-mcp-canary-py.service"
V2_PY_UNIT = REPO / "systemd/memory-mcp-v2-py.service"
ROLLBACK_README = REPO / "systemd/rollback/README.md"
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
    fail_restart_units: set[str] | None = None,
    fail_show: bool = False,
) -> Path:
    not_found = " ".join(sorted(not_found_units or set()))
    fail_stop = " ".join(sorted(fail_stop_units or set()))
    fail_restart = " ".join(sorted(fail_restart_units or set()))
    stub = tmp / "systemctl"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f"echo \"$*\" >> {json.dumps(str(log_file))}\n"
        "cmd=${1:-}\n"
        'if [ "$cmd" = "show" ]; then\n'
        f"  if [ {1 if fail_show else 0} -eq 1 ]; then echo 'Failed to connect to bus' >&2; exit 1; fi\n"
        '  unit="${@: -1}"\n'
        f'  for u in {not_found}; do\n'
        '    if [ "$unit" = "$u" ]; then echo "not-found"; exit 0; fi\n'
        "  done\n"
        '  echo "loaded"\n'
        "  exit 0\n"
        "fi\n"
        'if [ "$cmd" = "stop" ]; then\n'
        '  for unit in "${@:2}"; do\n'
        f'    for u in {fail_stop}; do\n'
        '      if [ "$unit" = "$u" ]; then echo "stop failed: $unit" >&2; exit 1; fi\n'
        "    done\n"
        f'    for u in {not_found}; do\n'
        '      if [ "$unit" = "$u" ]; then echo "Unit $unit not loaded." >&2; exit 5; fi\n'
        "    done\n"
        "  done\n"
        "  exit 0\n"
        "fi\n"
        'if [ "$cmd" = "restart" ]; then\n'
        '  for unit in "${@:2}"; do\n'
        f'    for u in {fail_restart}; do\n'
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


def _setup_rollback_env(tmp: Path, stub: Path, *, include_dropins: bool = True) -> tuple[dict[str, str], Path]:
    rb_dir = tmp / "rollback"
    rb_dir.mkdir(exist_ok=True)
    if include_dropins:
        (rb_dir / "memory-v2-proxy.l1.conf").write_text(
            (REPO / "systemd/rollback/memory-v2-proxy.l1.conf").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (rb_dir / "memory-session-maint.py.conf").write_text(
            (REPO / "systemd/rollback/memory-session-maint.py.conf").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    run_sd = tmp / "run-systemd"
    env = os.environ.copy()
    env.update(
        ROLLBACK_DIR=str(rb_dir),
        RUN_SYSTEMD_DIR=str(run_sd),
        SYSTEMCTL=str(stub),
        SKIP_WAIT_8010="1",
    )
    return env, run_sd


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
            "S0": (["stop memory-v2-proxy", "start memory-v2-proxy-py"], False, False),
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
                env, run_sd = _setup_rollback_env(tmp, stub)
                p = subprocess.run([str(ROLLBACK_L1), stage], env=env, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                actions = [
                    line for line in log_file.read_text(encoding="utf-8").splitlines() if not line.startswith("show ")
                ]
                self.assertEqual(actions, expected_actions)
                self.assertNotIn("stop memory-session-maint.service", actions)
                self.assertEqual((run_sd / "memory-v2-proxy.service.d/l1.conf").exists(), want_proxy_dropin)
                self.assertEqual((run_sd / "memory-session-maint.service.d/l1.conf").exists(), want_maint_dropin)
                # Idempotent re-run succeeds with identical drop-ins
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

        # Real stop failure on a loaded unit must NOT be swallowed, and must restore timer
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file, fail_stop_units={"memory-mcp-rs"})
            env, _ = _setup_rollback_env(tmp, stub)
            p = subprocess.run([str(ROLLBACK_L1), "S2"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0, "stop failure on loaded unit must not be hidden")
            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(calls.count("start memory-session-maint.timer"), 1)

        # systemctl show failure (e.g. D-Bus unavailable) must NOT be hidden
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file, fail_show=True)
            env, _ = _setup_rollback_env(tmp, stub)
            p = subprocess.run([str(ROLLBACK_L1), "S1"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0, "systemctl show failure must not be hidden")

    def test_err_trap_fires_inside_functions_with_set_E(self):
        """Finding 14: ERR trap must fire when a shell function fails (requires set -E)."""
        # Failure inside wait_listen_8010 (unbound port, 1s timeout)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file)
            env, _ = _setup_rollback_env(tmp, stub)
            env.pop("SKIP_WAIT_8010", None)
            # Pick a guaranteed closed loopback port
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            closed_port = sock.getsockname()[1]
            sock.close()
            env["WAIT_PORT"] = str(closed_port)
            env["WAIT_TIMEOUT"] = "1"
            p = subprocess.run([str(ROLLBACK_L1), "S4"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)
            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                calls.count("start memory-session-maint.timer"),
                1,
                f"ERR trap did not restore timer once on wait_listen_8010 failure: {calls}",
            )

        # Failure inside install_maint_dropin (missing drop-in source file)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "systemctl.log"
            stub = _make_fake_systemctl(tmp, log_file)
            env, _ = _setup_rollback_env(tmp, stub, include_dropins=False)
            p = subprocess.run([str(ROLLBACK_L1), "S5"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)
            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                calls.count("start memory-session-maint.timer"),
                1,
                f"ERR trap did not restore timer once on install_maint_dropin failure: {calls}",
            )

    def test_rollback_readme_documents_reboot_persistence(self):
        """Finding 14/15: systemd/rollback/README.md must exist and note reboot non-persistence."""
        self.assertTrue(ROLLBACK_README.is_file(), f"missing {ROLLBACK_README}")
        text = ROLLBACK_README.read_text(encoding="utf-8").lower()
        self.assertIn("/run", text)
        self.assertTrue("reboot" in text or "再起動" in text, "README must explain reboot persistence")
        self.assertIn("l2", text)


class TestCanaryUnitsAndIsolation(unittest.TestCase):
    def test_canary_py_unit_enforces_isolation_under_systemd_precedence(self):
        """Finding 11: EnvironmentFile overrides Environment=; canary-py must enforce isolation or refuse."""
        envs, env_files, exec_pre = _parse_unit_directives(CANARY_PY_UNIT)
        env_keys = {k for k, _ in envs}
        self.assertNotIn(
            "SESSION_ARCHIVE_BACKEND",
            env_keys,
            "Environment=SESSION_ARCHIVE_BACKEND is silently overridden by memory-v2.env EnvironmentFile=",
        )
        self.assertNotIn(
            "SESSION_SCOPE_POLICY",
            env_keys,
            "Environment=SESSION_SCOPE_POLICY is silently overridden by memory-v2.env EnvironmentFile=",
        )
        # Must require a later non-optional EnvironmentFile after /opt/es-memory/memory-v2.env
        paths = [p for _, p in env_files]
        self.assertIn("/opt/es-memory/memory-v2.env", paths)
        idx_v2 = paths.index("/opt/es-memory/memory-v2.env")
        later = env_files[idx_v2 + 1 :]
        self.assertTrue(
            any(not opt for opt, _ in later),
            f"canary-py must have a required (non-'-') EnvironmentFile after memory-v2.env: {env_files}",
        )
        self.assertTrue(
            any("verify-sessions" in line and "check-canary-env" in line for line in exec_pre),
            f"canary-py must enforce isolation in ExecStartPre: {exec_pre}",
        )

        # Simulate systemd merging production memory-v2.env + canary.env and run check-canary-env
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

            # Case 1: canary.env only sets PROXY_SHARED_SECRET -> prod s3 + pro-dev policy leaks -> MUST REFUSE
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
            self.assertNotEqual(p_leak.returncode, 0, f"leaked prod policy/bucket must be refused: {p_leak.stdout}")

            # Case 2: canary.env sets canary-only SESSION_SCOPE_POLICY (host="canary" + purge) -> PASSES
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
            self.assertEqual(p_ok.returncode, 0, f"valid canary-prefix policy should pass: {p_ok.stdout} {p_ok.stderr}")

            # Case 3: canary.env sets SESSION_ARCHIVE_BACKEND=none + empty/canary policy -> PASSES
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
            self.assertEqual(p_none.returncode, 0, f"SESSION_ARCHIVE_BACKEND=none in canary.env should pass: {p_none.stdout}")

            # Case 4: production index leaks -> MUST REFUSE
            bad_idx = dict(merged_ok, FACT_INDEX="memory-fact-v4")
            p_idx = subprocess.run(
                [str(VERIFY_SESSIONS), "check-canary-env"],
                env={**os.environ, **bad_idx},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_idx.returncode, 0)

            # Case 5: reusing production PROXY_SHARED_SECRET -> MUST REFUSE without echoing secret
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

            # Case 6: --require-canary-journal rejects production journal path and accepts canary path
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

    def test_v2_py_unit_serves_v4_indices(self):
        """Finding 1: memory-mcp-v2-py.service uses -v4 indices and aliases."""
        envs, env_files, _ = _parse_unit_directives(V2_PY_UNIT)
        env_map = dict(envs)
        self.assertEqual(env_map.get("FACT_INDEX"), "memory-fact-v4")
        self.assertEqual(env_map.get("KNOWLEDGE_INDEX"), "memory-knowledge-v4")
        self.assertEqual(env_map.get("EPISODE_INDEX"), "memory-episode-v4")
        self.assertEqual(env_map.get("SESSION_INDEX"), "memory-session-v4")
        self.assertEqual(env_map.get("SESSION_MESSAGE_INDEX"), "memory-session-message-v4")
        self.assertEqual(env_map.get("ALL_ALIAS"), "memory-all-v4")
        self.assertIn("/opt/es-memory/embedding-v4.env", [p for _, p in env_files])


class TestVerifySessions(unittest.TestCase):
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
            # Empty ES_URL fails when --seq-cut omitted
            clean_env = {k: v for k, v in os.environ.items() if k != "ES_URL"}
            p_empty = subprocess.run(
                [str(VERIFY_SESSIONS), "mark-cut", "--t-cut-file", str(tmp / "t.jsonl")],
                env=clean_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_empty.returncode, 1)

            # Fake ES for 404, 0 hits, userinfo rejection, and valid _seq_no
            mode = {"resp": "404", "hits": 0}

            class Handler(BaseHTTPRequestHandler):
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
                # Embedded password in --es-url argv must be rejected BEFORE connecting and without echoing password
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
                self.assertNotEqual(p_url.returncode, 0, "embedded userinfo password in --es-url must be refused")
                self.assertEqual(mode["hits"], before_hits, "must refuse userinfo URL before contacting ES")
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

            # Missing journal fails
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

            # Invalid --since fails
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

            # Omitting --seq-cut (with no t_cut.jsonl and no --journal-only) MUST FAIL instead of silently skipping ES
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
            self.assertEqual(p_skip.returncode, 1, "list-writes must fail (exit 1), not silently skip _seq_no union")

            # Explicit --journal-only succeeds and marks es_checked=False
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

            # With t_cut.jsonl (2 lines: first seq_cut=10, second seq_cut=99) + fake ES (2 pages),
            # omitting --seq-cut MUST read seq_cut=10 from first line and union all ES pages.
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

            # 1. sk_ok: main + subagent + tool-result all present and matching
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

            # 2. sk_deleted: listed in state.json, BUT file deleted from disk -> MUST be missing_source!
            del_path = proj / "sess-deleted.jsonl"

            # 3. sk_rewritten: file exists on disk, BUT state.json has stale inode -> MUST be missing_source!
            rew_main, rew_st = _make_session_file("sess-rewritten", b'{"r":1}\n' * 10)

            # 4. sk_truncated: file exists, dev/inode match, BUT size < baseline end_offset -> MUST be missing_source!
            tr_main, tr_st = _make_session_file("sess-truncated", b'{"t":1}\n')

            # 5. sk_missing_side: main ok, BUT baseline side file missing from tool-results/ -> MUST be missing_source!
            ms_main, ms_st = _make_session_file("sess-missing-side", b'{"m":1}\n' * 10)

            # 6. sk_missing_blob_in_b: readable, (a)-(d) OK, state.json blobs has t2.txt with matching raw sha,
            #    BUT baseline B lacks t2.txt -> MUST be in resend_candidates (step 4 (e))!
            mb_main, mb_st = _make_session_file("sess-missing-blob-in-b", b'{"k":1}\n' * 10)
            mb_tr_dir = proj / "sess-missing-blob-in-b" / "tool-results"
            mb_tr_dir.mkdir(parents=True)
            mb_tr = mb_tr_dir / "t2.txt"
            mb_tr_bytes = b"side file omitted on server"
            mb_tr.write_bytes(mb_tr_bytes)
            mb_tr_raw_sha = hashlib.sha256(mb_tr_bytes).hexdigest()

            # 7. sk_cursor_gt_zero: B has archived=False, state.json offset > 0, (a)-(d) OK -> MUST be resend_candidates!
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
                    str(del_path): {
                        "session_key": "sk_deleted",
                        "dev": 1,
                        "inode": 2,
                        "offset": 100,
                        "generation": 0,
                    },
                    str(rew_main): {
                        "session_key": "sk_rewritten",
                        "dev": rew_st.st_dev,
                        "inode": rew_st.st_ino + 99999,
                        "offset": rew_st.st_size,
                        "generation": 0,
                    },
                    str(tr_main): {
                        "session_key": "sk_truncated",
                        "dev": tr_st.st_dev,
                        "inode": tr_st.st_ino,
                        "offset": tr_st.st_size,
                        "generation": 0,
                    },
                    str(ms_main): {
                        "session_key": "sk_missing_side",
                        "dev": ms_st.st_dev,
                        "inode": ms_st.st_ino,
                        "offset": ms_st.st_size,
                        "generation": 0,
                    },
                    str(mb_main): {
                        "session_key": "sk_missing_blob_in_b",
                        "dev": mb_st.st_dev,
                        "inode": mb_st.st_ino,
                        "offset": mb_st.st_size,
                        "generation": 0,
                        "blobs": {"t2.txt": mb_tr_raw_sha},
                    },
                    str(cg_main): {
                        "session_key": "sk_cursor_gt_zero",
                        "dev": cg_st.st_dev,
                        "inode": cg_st.st_ino,
                        "offset": 50,
                        "generation": 0,
                    },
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

            # Run with NO journal file and NO ES_URL (simulating source host pro-dev/mini/neo)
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
                ],
                env=clean_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p.returncode, 1, f"missing sources must exit 1: {p.stdout} {p.stderr}")
            out = json.loads(p.stdout)
            self.assertEqual(out["checked"], 7)
            self.assertEqual(
                sorted(out["missing_source"]),
                ["sk_deleted", "sk_missing_side", "sk_rewritten", "sk_truncated"],
            )
            self.assertEqual(sorted(out["resend_candidates"]), ["sk_cursor_gt_zero", "sk_missing_blob_in_b"])
            self.assertEqual(out["ok_no_action"], ["sk_ok"])

            # Clean single-session run returns exit 0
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
                {
                    "_id": "f_new",
                    "_source": {"provenance": {"written_at": "2026-12-21T01:00:00Z"}, "memory_type": "fact"},
                },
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
                    "_source": {
                        "provenance": {"written_at": "2026-12-15T00:00:00Z"},
                        "derived_from": ["f_sup"],
                        "memory_type": "fact",
                    },
                },
                {
                    "_id": "f_derived_2",
                    "_source": {
                        "provenance": {"written_at": "2026-12-16T00:00:00Z"},
                        "derived_from": ["f_derived_1"],
                        "memory_type": "fact",
                    },
                },
                {
                    "_id": "f_unrelated",
                    "_source": {"provenance": {"written_at": "2026-12-01T00:00:00Z"}, "memory_type": "fact"},
                },
            ],
            "memory-knowledge-v4": [],
            "memory-episode-v4": [
                {
                    "_id": "ep_promoted",
                    "_source": {
                        "provenance": {"written_at": "2026-12-11T00:00:00Z"},
                        "promoted_to": "f_new",
                        "memory_type": "episode",
                    },
                }
            ],
        }
        seen_bodies: list[dict] = []

        def _matches(doc: dict, q: dict) -> bool:
            src = doc["_source"]
            should = q.get("bool", {}).get("should", [])
            for clause in should:
                if "range" in clause:
                    for field, cond in clause["range"].items():
                        gte = cond["gte"]
                        if field == "provenance.written_at":
                            val = src.get("provenance", {}).get("written_at")
                        else:
                            val = src.get(field)
                        if val is not None and val >= gte:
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

            # Missing index (404) must fail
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

    def test_check_hold_verifies_full_l1_state_ports_exe_cgroup_and_execstart(self):
        """Finding 12: check-hold must verify lock holder, proxy env, single-entry maint ExecStart, ss :18010/:8010, exe, cgroup unit."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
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

            # Build fake /proc entries
            (proc_root / str(child_pid)).mkdir(parents=True)
            (proc_root / str(child_pid) / "stat").write_text(f"{child_pid} (sleep) S {hold_pid} 1 1\n", encoding="utf-8")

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

            def _write_state(**overrides):
                cfg = {
                    "hold_main_pid": str(hold_pid),
                    "proxy_main_pid": str(proxy_pid),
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
                "    print(cfg['hold_main_pid'] if 'hold' in u else cfg['proxy_main_pid'])\n"
                "elif args[:3] == ['show', '-p', 'ExecStart']:\n"
                "    u = args[-1]\n"
                "    print(cfg['maint_exec'] if 'maint' in u else cfg['server_exec'])\n"
                "elif args and args[0] == 'is-active':\n"
                "    st = cfg['maint_active']\n"
                "    print(st)\n"
                "    sys.exit(0 if st == 'active' else 3)\n",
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
                SYSTEMCTL=str(fake_systemctl),
                LSLOCKS=str(fake_lslocks),
                SS=str(fake_ss),
                PROC_ROOT=str(proc_root),
                VENV_PYTHON=str(venv_py),
            )
            cmd = [
                str(VERIFY_SESSIONS),
                "check-hold",
                "--hold-pid-file",
                str(pid_file),
                "--maint-lock",
                maint_lock,
            ]

            # 1. Happy path
            _write_state()
            p_ok = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertEqual(p_ok.returncode, 0, f"{p_ok.stdout} {p_ok.stderr}")
            self.assertTrue(json.loads(p_ok.stdout)["ok"])

            # 2. :18010 still listening -> MUST FAIL
            _write_state(
                ss=(
                    "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    f'LISTEN 0      128    127.0.0.1:8010     0.0.0.0:*         users:(("uvicorn",pid={server_pid},fd=7))\n'
                    'LISTEN 0      128    127.0.0.1:18010    0.0.0.0:*         users:(("ai-memory-serv",pid=9999,fd=8))\n'
                )
            )
            p_18010 = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertNotEqual(p_18010.returncode, 0, f":18010 listening must fail: {p_18010.stdout}")

            # 3. :8010 exe is Rust binary instead of venv python -> MUST FAIL
            _write_state()
            server_exe.unlink()
            server_exe.symlink_to(rust_bin)
            p_exe = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertNotEqual(p_exe.returncode, 0, f"non-python :8010 exe must fail: {p_exe.stdout}")
            server_exe.unlink()
            server_exe.symlink_to(real_py)

            # 4. :8010 cgroup unit ExecStart is not uvicorn server:app -> MUST FAIL
            _write_state(
                server_exec="{ path=/opt/es-memory/bin/current/ai-memory-server ; argv[]=/opt/es-memory/bin/current/ai-memory-server ; ignore_errors=no }"
            )
            p_cg = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertNotEqual(p_cg.returncode, 0, f"non-uvicorn cgroup unit must fail: {p_cg.stdout}")

            # 5. Two ExecStart blocks on memory-session-maint.service (missing ExecStart= reset) -> MUST FAIL
            _write_state(
                maint_exec=(
                    "{ path=/opt/es-memory/bin/current/ai-memory-session-maint ; "
                    "argv[]=/opt/es-memory/bin/current/ai-memory-session-maint run ; ignore_errors=no } "
                    "{ path=/opt/es-memory/venv/bin/python ; "
                    "argv[]=/opt/es-memory/venv/bin/python /opt/es-memory/app-v2/sessions_maint.py run ; ignore_errors=no }"
                )
            )
            p_multi = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertNotEqual(p_multi.returncode, 0, f"multi-ExecStart maint unit must fail: {p_multi.stdout}")

            # 6. Wrong lock holder PID (positive control for non-systemd maint holding lock) -> MUST FAIL
            _write_state(
                lslocks={
                    "locks": [
                        {
                            "pid": 8888,
                            "type": "FLOCK",
                            "mode": "WRITE",
                            "blocker": None,
                            "path": maint_lock,
                        }
                    ]
                }
            )
            p_lock = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertNotEqual(p_lock.returncode, 0)

    def test_self_check_all_five_checks_and_never_ok_when_untested(self):
        """Finding 13: self-check validates state.json (3 plan samples), redactor+key, engine/pin+Rust conformance, flock."""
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

            lock_file = tmp / "lock"

            # Fake python ccs launcher that respects flock (does nothing when lock is held)
            py_ccs = tmp / "ccs-py"
            py_ccs.write_text(
                "#!/bin/sh\n"
                f"# python launcher referencing {share_dir}\n"
                f'exec "{sys.executable}" -I -c "\n'
                "import fcntl, sys\n"
                f'fh = open({str(lock_file)!r}, \'a+\')\n'
                "try:\n"
                "    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                "except BlockingIOError:\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
                '" "$@"\n',
                encoding="utf-8",
            )
            py_ccs.chmod(0o755)

            # 1. Empty state.json (0 entries tested) MUST FAIL without --allow-empty-state
            sf_empty = tmp / "state-empty.json"
            sf_empty.write_text(json.dumps({"version": 1, "files": {}}), encoding="utf-8")
            p_empty = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "self-check",
                    "--state-file",
                    str(sf_empty),
                    "--ccs-lock",
                    str(lock_file),
                    "--ccs-bin",
                    str(py_ccs),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_empty.returncode, 0, f"empty state.json must not report ok: {p_empty.stdout}")

            # 2. Plan §5.7 3 mandatory samples:
            #    (a) missing session_key, dev, inode -> PASSES
            #    (b) unknown extra key -> PASSES
            #    (c) matching dev & inode with missing offset -> FAILS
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
            p_good = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "self-check",
                    "--state-file",
                    str(sf_good),
                    "--ccs-lock",
                    str(lock_file),
                    "--ccs-bin",
                    str(py_ccs),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_good.returncode, 0, f"{p_good.stdout} {p_good.stderr}")
            out_good = json.loads(p_good.stdout)
            self.assertTrue(out_good["ok"])
            self.assertEqual(out_good["engine"], "python")
            self.assertEqual(out_good["pin"], pin)
            self.assertEqual(out_good["entries_checked"], 2)
            self.assertNotIn("super-secret-hmac-key-never-print", p_good.stdout + p_good.stderr)

            # Sample (c): matching dev & inode with missing offset -> MUST FAIL
            sf_bad_offset = tmp / "state-bad-offset.json"
            sf_bad_offset.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "files": {
                            str(real_file): {
                                "session_key": "sk_1",
                                "dev": st.st_dev,
                                "inode": st.st_ino,
                                "generation": 0,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            p_bad_off = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "self-check",
                    "--state-file",
                    str(sf_bad_offset),
                    "--ccs-lock",
                    str(lock_file),
                    "--ccs-bin",
                    str(py_ccs),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_bad_off.returncode, 0, "matching dev/inode missing offset must fail")

            # 3. Missing HMAC key -> MUST FAIL
            p_nokey = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "self-check",
                    "--state-file",
                    str(sf_good),
                    "--ccs-lock",
                    str(lock_file),
                    "--ccs-bin",
                    str(py_ccs),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(tmp / "nonexistent.key"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_nokey.returncode, 0)

            # 4. Fake ccs that ignores flock and mutates state.json -> MUST FAIL
            bad_ccs = tmp / "ccs-mutator"
            bad_ccs.write_text(
                f"#!{sys.executable}\n"
                f"from pathlib import Path\n"
                f"p = Path({str(sf_good)!r})\n"
                "p.write_text(p.read_text() + ' ')\n",
                encoding="utf-8",
            )
            bad_ccs.chmod(0o755)
            p_mut = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "self-check",
                    "--state-file",
                    str(sf_good),
                    "--ccs-lock",
                    str(lock_file),
                    "--ccs-bin",
                    str(bad_ccs),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_mut.returncode, 0, "ccs mutating state.json under lock must fail")
            # Restore sf_good cleanly
            sf_good.write_text(sf_good.read_text(encoding="utf-8").strip(), encoding="utf-8")

            # 5. Rust launcher: matching pin + _conformance redact parity -> PASSES; mismatch -> FAILS
            rust_bin = share_dir / "bin" / f"ccs-{pin}"
            rust_bin.parent.mkdir(parents=True)
            rust_bin.write_text(
                f"#!{sys.executable}\n"
                "import fcntl, json, sys\n"
                f"sys.path.insert(0, {str(share_dir / 'ccs')!r})\n"
                "import session_redact\n"
                "if sys.argv[1:4] == ['_conformance', 'redact', '--requests']:\n"
                "    for line in sys.stdin:\n"
                "        req = json.loads(line)\n"
                "        out, counts = session_redact.redact_text(req['input'], b'test-key-not-a-secret')\n"
                "        print(json.dumps({'out': out, 'counts': counts}))\n"
                "    sys.exit(0)\n"
                "if sys.argv[1:2] == ['ingest']:\n"
                f"    fh = open({str(lock_file)!r}, 'a+')\n"
                "    try:\n"
                "        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                "    except BlockingIOError:\n"
                "        sys.exit(0)\n"
                "    sys.exit(2)\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            rust_bin.chmod(0o755)
            rust_launcher = tmp / "ccs-rust"
            rust_launcher.write_text(f'#!/bin/sh\nexec "{rust_bin}" "$@"\n', encoding="utf-8")
            rust_launcher.chmod(0o755)

            p_rust_ok = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "self-check",
                    "--state-file",
                    str(sf_good),
                    "--ccs-lock",
                    str(lock_file),
                    "--ccs-bin",
                    str(rust_launcher),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_rust_ok.returncode, 0, f"{p_rust_ok.stdout} {p_rust_ok.stderr}")
            self.assertEqual(json.loads(p_rust_ok.stdout)["engine"], "rust")

            # Rust pin mismatch against DEPLOYED_SHA -> MUST FAIL
            (share_dir / "DEPLOYED_SHA").write_text("b" * 40 + "\n", encoding="utf-8")
            p_pin_bad = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "self-check",
                    "--state-file",
                    str(sf_good),
                    "--ccs-lock",
                    str(lock_file),
                    "--ccs-bin",
                    str(rust_launcher),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_pin_bad.returncode, 0, "Rust pin != DEPLOYED_SHA must fail")

            # Rust _conformance redact divergence -> MUST FAIL
            (share_dir / "DEPLOYED_SHA").write_text(pin + "\n", encoding="utf-8")
            rust_bin.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                "if sys.argv[1:4] == ['_conformance', 'redact', '--requests']:\n"
                "    for line in sys.stdin:\n"
                "        print(json.dumps({'out': 'DIVERGED', 'counts': {}}))\n"
                "    sys.exit(0)\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            rust_bin.chmod(0o755)
            p_div = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "self-check",
                    "--state-file",
                    str(sf_good),
                    "--ccs-lock",
                    str(lock_file),
                    "--ccs-bin",
                    str(rust_launcher),
                    "--share-dir",
                    str(share_dir),
                    "--hmac-key-file",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_div.returncode, 0, "Rust redactor divergence must fail")


if __name__ == "__main__":
    unittest.main(verbosity=1)
