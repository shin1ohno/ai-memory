#!/usr/bin/env python3
"""recall's optional Claude rerank (rerank.py) and the egress guard it shares.

The real es_backend.recall runs against a stubbed ES and Voyage; the Claude API is a
local fake HTTP server, so httpx, its timeouts and the request on the wire are real.

Usage: python3 test_rerank.py
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import sys
import threading
import time
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

os.environ.setdefault("ES_URL", "http://127.0.0.1:9")
os.environ.setdefault("ES_PASSWORD", "stub")
os.environ.setdefault("MEMORY_MCP_METRICS_FILE", "")

voyage = types.ModuleType("voyage")
voyage.VoyageUnavailable = type("VoyageUnavailable", (Exception,), {})
voyage.embedded = []


async def _embed_documents(texts):
    voyage.embedded.extend(texts)
    return [[0.0] for _ in texts]


async def _embed_query(text):
    return [0.0]


voyage.embed_documents = _embed_documents
voyage.embed_query = _embed_query
sys.modules["voyage"] = voyage

import es_backend as be  # noqa: E402  (after the stub)
import rerank  # noqa: E402

KEY = "test-key-5f1c"
# Everything the features need except the switches themselves, so a test that expects
# no call cannot pass because of a missing key or data class.
READY = {"ANTHROPIC_API_KEY": KEY, "MEMORY_DATA_CLASS": "personal"}
OURS = ("ANTHROPIC_API_KEY", "MEMORY_DATA_CLASS", "WORK_DATA_MARKERS", "CLAUDE_API_BASE_URL",
        "CLAUDE_RERANK", "RERANK_MODEL", "RERANK_TOP_N", "RERANK_TIMEOUT",
        "CLAUDE_ENRICH", "CLAUDE_ENRICH_EMBED", "ENRICH_MODEL", "ENRICH_TIMEOUT")


class FakeClaude:
    """Answers POST /v1/messages with `answer` as the JSON text. `drip` sends the
    response one byte at a time, which per-read timeouts never notice."""

    def __init__(self):
        self.requests = []
        self.answer = {}
        self.status = 200
        self.stop_reason = "end_turn"
        self.drip = 0.0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append((self.path, dict(self.headers.items()), body))
                out = json.dumps({
                    "stop_reason": fake.stop_reason,
                    "content": [{"type": "thinking", "thinking": "", "signature": "s"},
                                {"type": "text", "text": json.dumps(fake.answer)}],
                }).encode()
                self.send_response(fake.status)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                with contextlib.suppress(OSError):
                    if not fake.drip:
                        self.wfile.write(out)
                        return
                    for i in range(len(out)):
                        self.wfile.write(out[i:i + 1])
                        self.wfile.flush()
                        time.sleep(fake.drip)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class ClaudeCase(unittest.TestCase):
    def setUp(self):
        self.claude = FakeClaude()
        self.addCleanup(self.claude.close)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in OURS:
            os.environ.pop(name, None)
        os.environ.update(READY, CLAUDE_API_BASE_URL=self.claude.url)

    def quiet(self, coro):
        """(result, what was written to stderr)"""
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = asyncio.run(coro)
        return result, err.getvalue()


class Rerank(ClaudeCase):
    def setUp(self):
        super().setUp()
        self.claude.answer = {"order": [2, 0]}
        self.docs = [{"_id": f"d{i}", "_source": {"content": f"memory {i}", "tags": []}}
                     for i in range(5)]
        patcher = mock.patch.object(be, "_es_json", self.es_json)
        patcher.start()
        self.addCleanup(patcher.stop)

    async def es_json(self, method, path, body=None):
        return {"hits": {"hits": self.docs}}

    def recall(self, **kw):
        result, self.log = self.quiet(be.recall("the query", bump_use=False, **kw))
        return [h["id"] for h in result["hits"]]

    def on(self, **env):
        os.environ.update(CLAUDE_RERANK="true", **env)

    ORIGINAL = ["d0", "d1", "d2", "d3", "d4"]

    def test_off_by_default(self):
        with mock.patch.dict(sys.modules, {"rerank": None}):  # an import would raise
            self.assertEqual(self.recall(), self.ORIGINAL)
        self.assertEqual(self.claude.requests, [])

    def test_only_the_first_n_are_reordered(self):
        self.on(RERANK_TOP_N="3")
        before = asyncio.run(self._scores())
        self.assertEqual(self.recall(), ["d2", "d0", "d1", "d3", "d4"])
        self.assertEqual(asyncio.run(self._scores()), before)
        path, headers, body = self.claude.requests[0]
        self.assertEqual(path, "/v1/messages")
        self.assertEqual(headers["x-api-key"], KEY)
        self.assertEqual(body["model"], "claude-haiku-5-5")
        sent = json.loads(body["messages"][0]["content"])
        self.assertEqual(sent["query"], "the query")
        self.assertEqual([c["content"] for c in sent["candidates"]],
                         ["memory 0", "memory 1", "memory 2"])

    async def _scores(self):
        res = await be.recall("the query", bump_use=False)
        return {h["id"]: round(h["score"], 6) for h in res["hits"]}

    def test_a_candidate_from_below_top_k_can_be_returned(self):
        self.on()
        self.assertEqual(self.recall(top_k=1), ["d2"])

    def test_unknown_and_repeated_indexes_are_ignored(self):
        self.on()
        self.claude.answer = {"order": [4, 99, 4, -1, 1]}
        self.assertEqual(self.recall(), ["d4", "d1", "d0", "d2", "d3"])

    def test_http_failure_keeps_the_original_order(self):
        self.on()
        self.claude.status = 529
        self.assertEqual(self.recall(), self.ORIGINAL)
        self.assertEqual(len(self.claude.requests), 1)
        self.assertIn("HTTP 529", self.log)

    def test_timeout_bounds_the_wait_and_keeps_the_original_order(self):
        self.on(RERANK_TIMEOUT="0.4")
        self.claude.drip = 0.05  # ~8 s in total, never 0.4 s without a byte
        started = time.monotonic()
        self.assertEqual(self.recall(), self.ORIGINAL)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(len(self.claude.requests), 1)
        self.assertIn("TimeoutError", self.log)

    def test_an_unfinished_answer_keeps_the_original_order(self):
        self.on()
        self.claude.stop_reason = "refusal"
        self.assertEqual(self.recall(), self.ORIGINAL)

    def test_missing_key_sends_nothing(self):
        self.on()
        del os.environ["ANTHROPIC_API_KEY"]
        self.assertEqual(self.recall(), self.ORIGINAL)
        self.assertEqual(self.claude.requests, [])
        self.assertIn("ANTHROPIC_API_KEY is not set", self.log)

    def test_a_malformed_key_is_not_logged(self):
        self.on(ANTHROPIC_API_KEY=f"{KEY}\nrest")
        self.assertEqual(self.recall(), self.ORIGINAL)
        self.assertIn("RERANK failed", self.log)
        self.assertNotIn(KEY, self.log)

    def test_one_candidate_needs_no_call(self):
        self.on()
        self.docs = self.docs[:1]
        self.assertEqual(self.recall(), ["d0"])
        self.assertEqual(self.claude.requests, [])

    def test_a_store_not_declared_personal_sends_nothing(self):
        self.on()
        for value in (None, "", "work", "work-sensitive", "unknown"):
            with self.subTest(value=value):
                os.environ.pop("MEMORY_DATA_CLASS", None)
                if value is not None:
                    os.environ["MEMORY_DATA_CLASS"] = value
                self.assertEqual(self.recall(), self.ORIGINAL)
                self.assertEqual(self.claude.requests, [])
                self.assertIn("RERANK skipped", self.log)

    def test_a_work_sensitive_memory_sends_nothing(self):
        self.on()
        for field in ({"tags": ["work"]}, {"dataset": "memory-work"},
                      {"doc_key": "host/-home-me-work-repo/note"}):
            with self.subTest(field=field):
                self.docs[3] = {"_id": "d3", "_source": {"content": "memory 3", **field}}
                self.assertEqual(self.recall(), self.ORIGINAL)
                self.assertEqual(self.claude.requests, [])

    def test_a_work_sensitive_memory_after_the_first_n_is_not_sent(self):
        self.on(RERANK_TOP_N="3")
        self.docs[4]["_source"]["tags"] = ["work"]
        self.assertEqual(self.recall(), ["d2", "d0", "d1", "d3", "d4"])
        self.assertNotIn("memory 4", json.dumps(self.claude.requests[0][2]))


class Marker(ClaudeCase):
    def test_whole_words_only(self):
        self.assertFalse(rerank.is_work_sensitive({"tags": ["workflow", "network"]}))
        self.assertFalse(rerank.is_work_sensitive({}))
        self.assertTrue(rerank.is_work_sensitive({"tags": ["todo", "Work-Sensitive"]}))
        self.assertTrue(rerank.is_work_sensitive({"tags": "work"}))
        self.assertTrue(rerank.is_work_sensitive({"tags": ["a\nwork"]}))

    def test_configured_markers_add_to_the_default(self):
        self.assertFalse(rerank.is_work_sensitive({"tags": ["acme"]}))
        os.environ["WORK_DATA_MARKERS"] = "acme, 社内"
        self.assertTrue(rerank.is_work_sensitive({"tags": ["acme-kpi"]}))
        self.assertTrue(rerank.is_work_sensitive({"tags": ["社内"]}))
        self.assertTrue(rerank.is_work_sensitive({"tags": ["work"]}))


if __name__ == "__main__":
    unittest.main()
