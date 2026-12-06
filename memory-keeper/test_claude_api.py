#!/usr/bin/env python3
"""The keeper judge through the Claude API (KEEPER_JUDGE=api) and its CLI fallback.

The API is a local fake HTTP server and `claude` is a fake executable that records
the environment it got, so the request, the subprocess and the fallback are real.

Usage: python3 test_claude_api.py
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import claude_api  # noqa: E402
import claude_judge  # noqa: E402

KEY = "test-key-5f1c"
API = {"verdict": "ADD", "reason": "api"}
CLI = {"verdict": "NOOP", "reason": "cli"}

FAKE_CLAUDE = """#!{python}
import json, os, sys
with open({log!r}, "a") as f:
    f.write(json.dumps({{"argv": sys.argv[1:], "env": dict(os.environ)}}) + "\\n")
if os.environ.get("FAKE_CLAUDE_FAILS"):
    sys.exit(1)
print(json.dumps({{"result": {result!r}}}))
"""


class FakeApi:
    def __init__(self):
        self.requests = []
        self.status = 200
        self.headers = {}
        self.delay = 0
        self.text = json.dumps(API)
        self.stop_reason = "end_turn"
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                fake.requests.append((self.path, dict(self.headers.items()),
                                      json.loads(raw or b"null")))
                time.sleep(fake.delay)
                # An error page that echoes the key, as a debugging gateway would.
                out = json.dumps({
                    "echo": self.headers.get("x-api-key"),
                    "stop_reason": fake.stop_reason,
                    "content": [{"type": "thinking", "thinking": "", "signature": "s"},
                                {"type": "text", "text": fake.text}],
                }).encode()
                with contextlib.suppress(OSError):
                    self.send_response(fake.status, self.headers.get("x-api-key"))
                    for name, value in fake.headers.items():
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)

            do_GET = do_POST

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Judge(unittest.TestCase):
    def setUp(self):
        self.api = FakeApi()
        self.addCleanup(self.api.close)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cli_log = Path(tmp.name) / "calls"
        binary = Path(tmp.name) / "claude"
        binary.write_text(FAKE_CLAUDE.format(python=sys.executable, log=str(self.cli_log),
                                             result=json.dumps(CLI)))
        binary.chmod(0o755)
        patcher = mock.patch.dict(os.environ, {
            "CLAUDE_BIN": str(binary), "CLAUDE_API_BASE_URL": self.api.url,
            "ANTHROPIC_API_KEY": KEY, "CLAUDE_CODE_OAUTH_TOKEN": "test-oauth",
            "KEEPER_JUDGE": "api"})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("FAKE_CLAUDE_FAILS", None)

    def judge(self, model="sonnet", timeout=20):
        self.err = io.StringIO()
        with contextlib.redirect_stderr(self.err):
            return claude_judge.judge_json("the prompt", model, timeout=timeout, retries=1)

    def cli_calls(self):
        if not self.cli_log.exists():
            return []
        return [json.loads(line) for line in self.cli_log.read_text().splitlines()]

    def assert_fell_back(self, reason, **kw):
        self.assertEqual(self.judge(**kw), CLI)
        self.assertEqual(len(self.cli_calls()), 1)
        self.assertIn(reason, self.err.getvalue())
        self.assertNotIn(KEY, self.err.getvalue())

    def test_cli_is_the_default(self):
        for value in (None, "", "cli", "other"):
            with self.subTest(value=value):
                os.environ.pop("KEEPER_JUDGE", None)
                if value is not None:
                    os.environ["KEEPER_JUDGE"] = value
                self.assertEqual(self.judge(), CLI)
                self.assertEqual(self.api.requests, [])
                self.assertEqual(self.err.getvalue(), "")

    def test_api_verdict_without_the_cli(self):
        self.assertEqual(self.judge(), API)
        self.assertEqual(self.cli_calls(), [])
        (path, headers, body), = self.api.requests
        headers = {k.lower(): v for k, v in headers.items()}
        self.assertEqual(path, "/v1/messages")
        self.assertEqual(headers["x-api-key"], KEY)
        self.assertEqual(headers["anthropic-version"], claude_api.API_VERSION)
        self.assertEqual(body["messages"], [{"role": "user", "content": "the prompt"}])

    def test_cli_aliases_become_model_ids(self):
        for model, sent in (("sonnet", "claude-sonnet-5-5"), ("opus", "claude-opus-5-5"),
                            ("claude-opus-5", "claude-opus-5")):
            self.judge(model=model)
            self.assertEqual(self.api.requests[-1][2]["model"], sent)

    def test_fenced_json_is_accepted(self):
        self.api.text = "```json\n" + json.dumps(API) + "\n```"
        self.assertEqual(self.judge(), API)

    def test_http_error_falls_back_without_logging_the_body(self):
        self.api.status = 500
        self.assert_fell_back("HTTPError 500")

    def test_timeout_falls_back(self):
        self.api.delay = 5
        self.assert_fell_back("TimeoutError", timeout=1)

    def test_missing_key_falls_back_without_a_request(self):
        del os.environ["ANTHROPIC_API_KEY"]
        self.assert_fell_back("ANTHROPIC_API_KEY is not set")
        self.assertEqual(self.api.requests, [])

    def test_a_malformed_key_is_not_logged(self):
        os.environ["ANTHROPIC_API_KEY"] = f"{KEY}\nrest"
        self.assert_fell_back("ValueError")

    def test_an_unfinished_answer_falls_back(self):
        self.api.stop_reason = "refusal"
        self.assert_fell_back("did not end normally")

    def test_an_answer_that_is_not_json_falls_back(self):
        self.api.text = "ADD"
        self.assert_fell_back("no Claude API verdict")

    def test_an_answer_that_is_not_an_object_falls_back(self):
        self.api.text = "[]"
        self.assert_fell_back("not an object")

    def test_an_answer_with_the_key_is_dropped(self):
        self.api.text = json.dumps({"verdict": KEY})
        self.assert_fell_back("contains the API key")

    def test_a_redirect_does_not_get_the_key(self):
        other = FakeApi()
        self.addCleanup(other.close)
        self.api.status = 302
        self.api.headers = {"Location": other.url + "/v1/messages"}
        self.assert_fell_back("HTTPError 302")
        self.assertEqual(other.requests, [])

    def test_no_verdict_when_both_fail(self):
        self.api.status = 500
        os.environ["FAKE_CLAUDE_FAILS"] = "1"
        with self.assertRaises(claude_judge.JudgeError) as caught:
            self.judge()
        self.assertNotIn(KEY, str(caught.exception) + self.err.getvalue())
        self.assertEqual(len(self.api.requests), 1)
        self.assertEqual(len(self.cli_calls()), 2)

    def test_the_cli_never_gets_the_api_key(self):
        # `claude -p` would use it instead of the subscription token.
        for value in ("cli", "api"):
            with self.subTest(value=value):
                os.environ["KEEPER_JUDGE"] = value
                self.api.status = 500
                self.judge()
                env = self.cli_calls()[-1]["env"]
                self.assertNotIn("ANTHROPIC_API_KEY", env)
                self.assertEqual(env["CLAUDE_CODE_OAUTH_TOKEN"], "test-oauth")


if __name__ == "__main__":
    unittest.main()
