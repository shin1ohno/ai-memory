#!/usr/bin/env python3
"""Tests for bin/rollback-l1 and bin/verify-sessions (S-ROLLBACK-W5) using fakes only."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

REPO = Path(__file__).resolve().parent.parent
ROLLBACK_L1 = REPO / "bin/rollback-l1"
VERIFY_SESSIONS = REPO / "bin/verify-sessions"

loader = importlib.machinery.SourceFileLoader("verify_sessions", str(VERIFY_SESSIONS))
spec = importlib.util.spec_from_loader("verify_sessions", loader)
vs = importlib.util.module_from_spec(spec)
loader.exec_module(vs)


class TestRollbackW5(unittest.TestCase):
    def test_rollback_l1_tolerate_unloaded_and_trap_restores_timer(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            rb_dir = tmp / "rollback"
            rb_dir.mkdir()
            (rb_dir / "memory-v2-proxy.l1.conf").write_text(
                (REPO / "systemd/rollback/memory-v2-proxy.l1.conf").read_text()
            )
            (rb_dir / "memory-session-maint.py.conf").write_text(
                (REPO / "systemd/rollback/memory-session-maint.py.conf").read_text()
            )
            run_sd = tmp / "run-systemd"
            log_file = tmp / "systemctl.log"
            stub = tmp / "systemctl"
            # Fail on restart memory-v2-proxy to verify trap restores timer
            stub.write_text(
                f"#!/usr/bin/env bash\n"
                f"echo \"$*\" >> {log_file}\n"
                f"if [ \"$1\" = restart ] && [ \"$2\" = memory-v2-proxy ]; then exit 1; fi\n"
            )
            stub.chmod(0o755)
            env = os.environ.copy()
            env.update(
                ROLLBACK_DIR=str(rb_dir),
                RUN_SYSTEMD_DIR=str(run_sd),
                SYSTEMCTL=str(stub),
                SKIP_WAIT_8010="1",
            )
            p = subprocess.run([str(ROLLBACK_L1), "S2"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)
            calls = log_file.read_text().splitlines()
            self.assertIn("start memory-session-maint.timer", calls)

    def test_verify_sessions_defaults_and_strict_errors(self):
        parser = vs.build_parser()
        # --es-password must NOT be accepted on CLI argv
        with self.assertRaises(SystemExit):
            parser.parse_args(["mark-cut", "--es-password", "secret"])

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # Missing journal must fail (exit != 0)
            p_miss = subprocess.run(
                [str(VERIFY_SESSIONS), "list-writes", "--since", "2026-12-21T00:00:00Z", "--journal", str(tmp / "missing.jsonl")],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_miss.returncode, 0)

            # Invalid --since must fail
            j = tmp / "journal.jsonl"
            j.write_text("")
            p_bad_ts = subprocess.run(
                [str(VERIFY_SESSIONS), "list-writes", "--since", "not-a-timestamp", "--journal", str(j)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_bad_ts.returncode, 0)

            # proc names are "server" and "maint" (not "session-maint") + parsed timestamp compare
            j.write_text(
                "\n".join(
                    [
                        json.dumps({"ts": "2026-12-21T00:00:01+00:00", "proc": "server", "session_key": "k_srv"}),
                        json.dumps({"ts": "2026-12-21T00:00:02Z", "proc": "maint", "session_key": "k_mnt"}),
                        json.dumps({"ts": "2026-12-21T00:00:03Z", "proc": "session-maint", "session_key": "k_wrong"}),
                    ]
                )
                + "\n"
            )
            p_ok = subprocess.run(
                [str(VERIFY_SESSIONS), "list-writes", "--since", "2026-12-21T00:00:00Z", "--journal", str(j)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            res = json.loads(p_ok.stdout)
            self.assertEqual(res["session_keys"], ["k_mnt", "k_srv"])

            # mark-cut fails on empty ES_URL when --seq-cut is not given
            p_mc = subprocess.run(
                [str(VERIFY_SESSIONS), "mark-cut", "--t-cut-file", str(tmp / "t.jsonl")],
                env={k: v for k, v in os.environ.items() if k != "ES_URL"},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_mc.returncode, 0)

    def test_extract_memory_docs_plan42_paging_and_404_error(self):
        pages = [
            {
                "hits": {
                    "hits": [
                        {
                            "_id": "d1",
                            "_source": {
                                "provenance": {"written_at": "2026-12-21T01:00:00Z"},
                                "derived_from": ["d0"],
                            },
                            "sort": ["2026-12-21T01:00:00Z", "d1"],
                        }
                    ]
                }
            },
            {
                "hits": {
                    "hits": [
                        {
                            "_id": "d2",
                            "_source": {
                                "provenance": {"written_at": "2026-12-21T02:00:00Z"},
                                "superseded_at": "2026-12-21T02:05:00Z",
                                "promoted_to": ["k1"],
                            },
                            "sort": ["2026-12-21T02:00:00Z", "d2"],
                        }
                    ]
                }
            },
            {"hits": {"hits": []}},
        ]
        seen_bodies = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode())
                seen_bodies.append(body)
                if "missing-idx" in self.path:
                    self.send_response(404)
                    self.end_headers()
                    return
                idx = min(len(seen_bodies) - 1, len(pages) - 1)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(pages[idx]).encode())

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            p = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "extract-memory-docs",
                    "--since",
                    "2026-12-21T00:00:00Z",
                    "--es-url",
                    f"http://127.0.0.1:{srv.server_port}",
                    "--indices",
                    "memory-fact-v4",
                    "--limit",
                    "1",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            self.assertEqual([d["_id"] for d in out["docs"]], ["d1", "d2"])
            # Must query provenance.written_at / superseded_at, not created_at
            q_str = json.dumps(seen_bodies[0])
            self.assertIn("provenance.written_at", q_str)
            self.assertIn("superseded_at", q_str)
            self.assertNotIn("created_at", q_str)

            # Missing index (404) must fail
            p404 = subprocess.run(
                [
                    str(VERIFY_SESSIONS),
                    "extract-memory-docs",
                    "--since",
                    "2026-12-21T00:00:00Z",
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

    def test_self_check_requires_ccs_bin_and_nonempty_state(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sf = tmp / "state.json"
            sf.write_text(json.dumps({"version": 1, "files": {}}))
            p = subprocess.run(
                [str(VERIFY_SESSIONS), "self-check", "--state-file", str(sf), "--ccs-lock", str(tmp / "lock")],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p.returncode, 0)


if __name__ == "__main__":
    unittest.main()
