#!/usr/bin/env python3
"""Write-time enrichment (enrich.py) through es_backend's four write paths.

ES and Voyage are stubs that record what they were given; the Claude API is
test_rerank's local fake server.

Usage: python3 test_enrich.py
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from unittest import mock

import test_rerank as base
import enrich
from test_rerank import KEY, be, voyage

LONG = "\n\n".join(f"Paragraph {i}. " + f"word{i} " * 120 for i in range(6))
ANSWER = {"tags": ["bicycle", "todo"], "summary": "A summary.",
          "context_header": "About the bicycle."}
STORED = {**ANSWER, "model": "claude-haiku-5-5"}


class _Response:
    is_error = False

    def __init__(self, payload):
        self.payload = payload

    def json(self):
        return self.payload

    def raise_for_status(self):
        pass


class Enrich(base.ClaudeCase):
    def setUp(self):
        super().setUp()
        self.claude.answer = dict(ANSWER)
        self.written = []
        self.target = None       # what an id lookup finds (revise)
        self.prior_tags = None   # tags of the version an ingest supersedes
        voyage.embedded.clear()
        case = self

        class Es:
            async def request(self, method, path, json=None):
                case.written.append(json)
                return _Response({"_id": "new"})

        async def es_json(method, path, body=None):
            query = (body or {}).get("query", {})
            if "ids" in query:
                return {"hits": {"hits": [case.target]}}
            if case.prior_tags and body.get("_source") == ["tags"]:
                return {"hits": {"hits": [{"_source": {"tags": case.prior_tags}}]}}
            return {"hits": {"hits": []}, "updated": 0}

        async def bulk(index, docs):
            case.written.extend(docs)

        for name, value in (("_es", Es()), ("_es_json", es_json), ("_bulk_index", bulk),
                            ("authorize_supersede", lambda *a: True),
                            ("audit_supersede", lambda *a: None)):
            patcher = mock.patch.object(be, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def revise(self, index, text, **source):
        self.target = {"_id": "old", "_index": index, "_source": source}
        return be.revise("old", text, {}, "authorization_code", "me")

    def paths(self):
        """name -> (coroutine, the stored texts it must produce)"""
        return {
            "fact": (be.remember_fact("a fact", ["t"], {}), ["a fact"]),
            "episode": (be.append_episode("an episode", ["t"], {}), ["an episode"]),
            "knowledge": (be.ingest_document(LONG, "notes", tags=["t"]), be.chunk_text(LONG)),
            "revise fact": (self.revise_later("memory-fact", "new text", memory_type="fact",
                                              tags=["t"]), ["new text"]),
            "revise knowledge": (self.revise_later("memory-knowledge", LONG, dataset="notes",
                                                   doc_key="k", parent_id="p", tags=["t"]),
                                 be.chunk_text(LONG)),
        }

    async def revise_later(self, *args, **source):
        return await self.revise(*args, **source)

    def each_path(self):
        for name, (coro, texts) in self.paths().items():
            self.written.clear()
            self.claude.requests.clear()
            voyage.embedded.clear()
            with self.subTest(path=name):
                _, self.log = self.quiet(coro)
                yield texts

    def test_off_by_default_stores_and_embeds_the_text_unchanged(self):
        # The second switch alone must not do anything either.
        os.environ["CLAUDE_ENRICH_EMBED"] = "true"
        with mock.patch.dict(sys.modules, {"enrich": None}):  # an import would raise
            for texts in self.each_path():
                self.assertEqual([d["content"] for d in self.written], texts)
                self.assertEqual(voyage.embedded, texts)
                self.assertTrue(all("enrichment" not in d for d in self.written))
                self.assertEqual(self.claude.requests, [])

    def test_on_stores_separate_fields_and_embeds_the_plain_text(self):
        os.environ["CLAUDE_ENRICH"] = "true"
        for texts in self.each_path():
            self.assertEqual([d["content"] for d in self.written], texts)
            self.assertEqual(voyage.embedded, texts)
            self.assertTrue(all(d["enrichment"] == STORED for d in self.written))
            # A generated tag is not a routing key.
            self.assertTrue(all(d["tags"] == ["t"] for d in self.written))
            self.assertEqual(len(self.claude.requests), 1)

    def test_second_switch_puts_the_header_into_the_embedded_text_only(self):
        os.environ.update(CLAUDE_ENRICH="true", CLAUDE_ENRICH_EMBED="true")
        for texts in self.each_path():
            self.assertEqual([d["content"] for d in self.written], texts)
            self.assertEqual(voyage.embedded, [f"About the bicycle.\n\n{t}" for t in texts])

    def test_second_switch_without_an_enrichment_embeds_the_plain_text(self):
        os.environ.update(CLAUDE_ENRICH="true", CLAUDE_ENRICH_EMBED="true")
        self.claude.status = 500
        for texts in self.each_path():
            self.assertEqual(voyage.embedded, texts)

    def test_claude_sees_the_whole_document_once(self):
        os.environ["CLAUDE_ENRICH"] = "true"
        self.quiet(be.ingest_document(LONG, "notes"))
        (_, headers, body), = self.claude.requests
        self.assertEqual(headers["x-api-key"], KEY)
        sent = json.loads(body["messages"][0]["content"])["content"]
        self.assertEqual(sent.split(), LONG.split())

    def test_a_failure_stores_the_memory_without_enrichment(self):
        os.environ["CLAUDE_ENRICH"] = "true"
        self.claude.status = 500
        for texts in self.each_path():
            self.assertEqual([d["content"] for d in self.written], texts)
            self.assertTrue(all("enrichment" not in d for d in self.written))
            self.assertIn("HTTP 500", self.log)

    def test_limits(self):
        os.environ["CLAUDE_ENRICH"] = "true"
        self.claude.answer = {"tags": ["x" * 99] * 20, "summary": "s" * 5000,
                              "context_header": "h" * 5000}
        self.quiet(be.append_episode("an episode", [], {}))
        got = self.written[0]["enrichment"]
        self.assertEqual((len(got["tags"]), len(got["tags"][0]), len(got["summary"]),
                          len(got["context_header"])), (8, 64, 1000, 300))

    def test_a_size_out_of_range_is_not_sent(self):
        for text in ("", "x" * (enrich.MAX_CHARS + 1)):
            got, log = self.quiet(enrich.enrich(text, {}))
            self.assertEqual((got, self.claude.requests), ({}, []))
            self.assertIn("ENRICH skipped", log)
        self.assertEqual(self.quiet(enrich.enrich("x" * enrich.MAX_CHARS, {}))[0],
                         {"enrichment": STORED})

    def test_a_store_not_declared_personal_sends_nothing(self):
        os.environ["CLAUDE_ENRICH"] = "true"
        for value in ("", "work"):
            os.environ["MEMORY_DATA_CLASS"] = value
            for texts in self.each_path():
                self.assertEqual([d["content"] for d in self.written], texts)
                self.assertTrue(all("enrichment" not in d for d in self.written))
                self.assertEqual(self.claude.requests, [])
                self.assertIn("ENRICH skipped", self.log)

    def test_a_work_sensitive_memory_sends_nothing(self):
        os.environ["CLAUDE_ENRICH"] = "true"
        work = ["work"]
        writes = {
            "fact": lambda: be.remember_fact("a fact", work, {}),
            "episode": lambda: be.append_episode("an episode", work, {}),
            "knowledge tags": lambda: be.ingest_document("doc", "notes", tags=work),
            "dataset": lambda: be.ingest_document("doc", "work-notes"),
            "doc_key": lambda: be.ingest_document("doc", "file-memory", "h/-home-work-repo/n"),
            "revise": lambda: self.revise("memory-fact", "new", memory_type="fact", tags=work),
        }
        for name, write in writes.items():
            with self.subTest(path=name):
                self.written.clear()
                self.quiet(write())
                self.assertEqual(len(self.written), 1)
                self.assertNotIn("enrichment", self.written[0])
                self.assertEqual(self.claude.requests, [])

    def test_inherited_work_tags_count(self):
        # tags=None inherits the superseded version's tags, so the guard has to look
        # at the resolved list, not at the argument.
        os.environ["CLAUDE_ENRICH"] = "true"
        self.prior_tags = ["work"]
        self.quiet(be.ingest_document("doc", "notes", "k"))
        self.assertEqual(self.written[0]["tags"], ["work"])
        self.assertEqual(self.claude.requests, [])


if __name__ == "__main__":
    unittest.main()
