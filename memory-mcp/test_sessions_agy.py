#!/usr/bin/env python3
"""Synthetic projection round trips against the existing in-memory sinks."""

from __future__ import annotations

import copy
import json
import unittest

import test_sessions_app as t
import sessions_search as ss


CWD = "/synthetic/work"
USER_TEXT = "shared agy visible user marker"
ASSISTANT_TEXT = "shared agy visible assistant marker"


def header():
    return {"type": "agy-session", "format": "agy-text/1", "uuid": t.SID,
            "timestamp": "2026-11-29T00:00:00Z", "cwd": CWD,
            "cwd_candidates": [CWD], "entrypoint": "agy-unknown"}


def message(idx, role="user", text=USER_TEXT):
    return {"type": role, "format": "agy-text/1", "uuid": f"agy:{t.SID}:step:{idx}",
            "agy_step_idx": idx, "timestamp": f"2026-11-29T00:00:{idx + 1:02d}Z",
            "cwd": CWD, "entrypoint": "agy-unknown",
            "message": {"role": role, "content": [{"type": "text", "text": text}]}}


def agy_body(records=None, offset=0, generation=0):
    if records is None:
        records = [header(), message(0), message(1, "assistant", ASSISTANT_TEXT)]
    return t.segment_body([r if isinstance(r, str) else json.dumps(r) for r in records],
                          offset, generation=generation, pdir="agy-" + t.SID,
                          source="agy", source_format="agy-text/1", jsonl_path="agy:" + t.SID)


def matches(query, doc):
    if "match_all" in query:
        return True
    if "term" in query:
        return all(doc.get(k) == v for k, v in query["term"].items())
    if "terms" in query:
        return all(doc.get(k) in v for k, v in query["terms"].items())
    if "prefix" in query:
        return all(str(doc.get(k) or "").startswith(v) for k, v in query["prefix"].items())
    if "exists" in query:
        return doc.get(query["exists"]["field"]) is not None
    if "range" in query:
        return all(doc.get(k) is not None and doc[k] >= v["gte"]
                   for k, v in query["range"].items())
    if "multi_match" in query:
        spec = query["multi_match"]
        text = " ".join(doc.get(f.split("^")[0]) or "" for f in spec["fields"]).casefold()
        return all(word in text for word in spec["query"].casefold().split())
    if "bool" in query:
        b = query["bool"]
        required = b.get("filter", []) + b.get("must", [])
        should = b.get("should", [])
        minimum = b.get("minimum_should_match", 0 if required else bool(should))
        return (all(matches(q, doc) for q in required)
                and not any(matches(q, doc) for q in b.get("must_not", []))
                and sum(matches(q, doc) for q in should) >= minimum)
    raise AssertionError(f"unsupported fake query {query}")


class Receiver(t.FakeES):
    async def request(self, method, path, json=None, **kw):
        base = path.split("?")[0]
        index, _, operation = base.strip("/").partition("/")
        if method == "POST" and operation == "_mget":
            self.calls.append((method, path))
            return t.FakeResp(200, {"docs": [
                {"_id": key, "found": key in self._idx(index),
                 **({"_source": copy.deepcopy(self._idx(index)[key][0])}
                    if key in self._idx(index) else {})} for key in json["ids"]]})
        if method != "POST" or operation != "_search":
            return await super().request(method, path, json=json, **kw)
        self.calls.append((method, path))
        query = json["knn"]["filter"] if "knn" in json else json["query"]
        docs = [(key, src) for key, (src, _) in self._idx(index).items() if matches(query, src)]
        if "aggs" in json:
            counts = {}
            for _, src in docs:
                key = src["session_key"]
                counts[key] = counts.get(key, 0) + 1
            return t.FakeResp(200, {"aggregations": {"per_session": {"buckets": [
                {"key": key, "doc_count": count} for key, count in counts.items()]}}})
        if "sort" in json:
            field = next(iter(json["sort"][0]))
            docs.sort(key=lambda row: row[1].get(field) or "", reverse=True)
        if "collapse" in json:
            seen, collapsed = set(), []
            for row in docs:
                if row[1]["session_key"] not in seen:
                    seen.add(row[1]["session_key"])
                    collapsed.append(row)
            docs = collapsed
        hits = []
        for key, src in docs[:json["size"]]:
            hit = {"_id": key, "_source": copy.deepcopy(src), "_score": 1.0}
            if "highlight" in json:
                hit["highlight"] = {"text": [src.get("text") or ""]}
            hits.append(hit)
        return t.FakeResp(200, {"hits": {"hits": hits}})


class Agy(t.Base):
    def setUp(self):
        super().setUp()
        self.receiver = Receiver()
        t.FAKE = self.receiver
        t._be._es = self.receiver
        self.saved_embed = ss.EMBED_QUERY
        ss._CACHE.clear()

        async def embed(_):
            return [1.0, 0.0]

        ss.EMBED_QUERY = embed

    def tearDown(self):
        ss.EMBED_QUERY = self.saved_embed
        ss._CACHE.clear()
        self.c.close()

    def search(self, **body):
        response = self.c.post(t.PREFIX + "/search", json=body, headers=t.PRO_DEV)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["sessions"]

    def preview(self, key, **params):
        return self.c.get(t.PREFIX + "/preview", params={"session_key": key, **params},
                          headers=t.PRO_DEV)

    def docs(self):
        return [src for src, _ in self.receiver.indices.get("memory-session-message", {}).values()]

    def assert_empty_sinks(self):
        self.assertFalse(self.store.objects)
        self.assertFalse(any(self.receiver.indices.values()))
        self.assertFalse(self.embedded)

    def accept(self, body=None):
        response = self.ingest(agy_body() if body is None else body)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["session_key"]

    def test_agy_visible_messages_round_trip(self):
        key = self.accept()
        docs = self.docs()
        self.assertEqual([d["text"] for d in docs], [USER_TEXT, ASSISTANT_TEXT])
        self.assertEqual([d["role"] for d in docs], ["user", "assistant"])
        self.assertEqual([d["ts"] for d in docs], ["2026-11-29T00:00:01Z", "2026-11-29T00:00:02Z"])
        self.assertTrue(all(d["uuid"].startswith("agy:" + t.SID + ":step:") for d in docs))
        self.assertTrue(all(d["tool_text"] is None and d["tool_names"] == []
                            and not d["interactive"] and not d["is_sidechain"] for d in docs))
        self.assertEqual(len(self.embedded), 2)
        session = self.session(key)
        self.assertEqual(session["entrypoint"], "agy-unknown")
        self.assertEqual(session["project_dir"], "agy-" + t.SID)
        self.assertEqual(session["jsonl_path"], "agy:" + t.SID)
        self.assertEqual(session["cwd_candidates"], [CWD])
        self.assertFalse(session["resume_cwd_verified"])
        self.assertFalse(session["archive_complete"])
        self.assertTrue(session["archived"])
        self.assertEqual(self.search(q="visible", supported_sources=["agy"]), [])
        for mode in ("lexical", "hybrid"):
            rows = self.search(q="visible", mode=mode, deep=True, include_headless=True,
                               supported_sources=["agy"])
            self.assertEqual([r["session_key"] for r in rows], [key])
            self.assertEqual(rows[0]["hit_count"], 2)
        preview = self.preview(key, source_format="agy-text/1")
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertEqual([s["fragment"] for s in preview.json()["snippets"]],
                         [USER_TEXT, ASSISTANT_TEXT])
        self.assertEqual([s["role"] for s in preview.json()["snippets"]], ["user", "assistant"])
        matched = self.preview(key, source_format="agy-text/1", q="visible")
        self.assertEqual(matched.status_code, 200, matched.text)
        self.assertEqual({s["fragment"] for s in matched.json()["snippets"]}, {USER_TEXT, ASSISTANT_TEXT})
        self.assertEqual(self.search(q="TOOL_SENTINEL", deep=True, include_headless=True,
                                     supported_sources=["agy"]), [])
        self.assertEqual(self.search(q="REASONING_SENTINEL", include_headless=True,
                                     supported_sources=["agy"]), [])

    def test_agy_schema_is_validated_before_storage(self):
        malformed = []
        for where, field, value in [
            ("content", "extra", "TOOL_SENTINEL"), ("message", "usage", {}),
            ("record", "reasoning", "REASONING_SENTINEL"), ("record", "usage", {}),
            ("record", "format", "agy-text/2"), ("record", "uuid", "bad-uuid"),
            ("record", "agy_step_idx", -1), ("record", "agy_step_idx", True),
            ("record", "agy_step_idx", 0.5), ("record", "agy_step_idx", "0"),
            ("message", "role", "assistant"), ("content", "type", "tool_result"),
            ("content", "type", "thinking"), ("record", "entrypoint", "cli"),
            ("record", "timestamp", "yesterday"), ("record", "timestamp", "2026-11-29T00:00:01"),
            ("record", "timestamp", "2026-02-30T00:00:01Z"), ("record", "cwd", "/outside"),
            ("record", "type", {}), ("record", "message", None),
        ]:
            rows = [header(), message(0)]
            rec = rows[1]
            target = rec if where == "record" else rec["message"] if where == "message" else rec["message"]["content"][0]
            target[field] = value
            malformed.append((f"{where}.{field}={value}", agy_body(rows)))
        for field in message(0):
            rows = [header(), message(0)]
            rows[1].pop(field)
            malformed.append(("missing message " + field, agy_body(rows)))
        for field in header():
            rows = [header(), message(0)]
            rows[0].pop(field)
            malformed.append(("missing header " + field, agy_body(rows)))
        for field, value in (("uuid", "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"),
                             ("cwd_candidates", []), ("cwd_candidates", ["relative"]),
                             ("cwd_candidates", [CWD, CWD]), ("cwd_candidates", [CWD, {}]),
                             ("cwd", "/synthetic/../work"), ("extra", "unknown")):
            rows = [header(), message(0)]
            rows[0][field] = value
            malformed.append(("header " + field, agy_body(rows)))
        for field, value in (("source_format", "agy-text/2"), ("source_format", None),
                             ("source", "claude"), ("source", "codex"), ("source", "unknown"),
                             ("kind", "subagent"), ("project_dir", t.PDIR),
                             ("project_dir", "agy-bbbbbbbb-cccc-dddd-eeee-ffffffffffff"),
                             ("jsonl_path", "/synthetic/native.db"), ("session_id", "-" * 36)):
            body = agy_body()
            body["file"][field] = value
            malformed.append(("file " + field, body))
        body = agy_body()
        body["file"].pop("source_format")
        malformed.append(("missing file format", body))
        body = agy_body()
        body["file"].update(kind="subagent", agent_id="synthetic-agent", parent_session_id=t.SID)
        malformed.append(("fully specified subagent", body))
        for rows in ([message(0)], [header(), header()], [header(), message(0), message(0)],
                     [header(), message(1), message(0)],
                     [header(), {"type": "agy-usage", "native_input_tokens": 1}],
                     [header(), {**message(0), "message": {"role": "user", "content": "text"}}],
                     [header(), {**message(0), "message": {"role": "user", "content": []}}]):
            malformed.append(("record order/shape", agy_body(rows)))
        duplicate = json.dumps(message(0)).replace('"agy_step_idx": 0', '"agy_step_idx": 9,"agy_step_idx":0')
        malformed.append(("duplicate JSON key", agy_body([header(), duplicate])))
        bad = message(1)
        bad["message"]["content"].append({"type": "tool_use", "text": "TOOL_SENTINEL"})
        malformed.append(("valid prefix then invalid message", agy_body([header(), message(0), bad])))
        malformed.append(("invalid tombstone", agy_body([header(), {
            "type": "session-search-tombstone", "reason": "unmasked_secret", "kinds": [],
            "line_offset": True}])))
        for source, pdir in (("claude", t.PDIR), ("codex", "codex-work")):
            body = t.segment_body(agy_body()["segment"]["lines"], 0, pdir=pdir, source=source)
            malformed.append(("masked source confusion " + source, body))
        for name, body in malformed:
            with self.subTest(case=name):
                response = self.ingest(body)
                self.assertIn(response.status_code, (400, 422), response.text)
                self.assert_empty_sinks()
        self.accept()
        self.assertEqual(len(self.docs()), 2)

    def test_agy_redaction_scope_generation_and_purge(self):
        canary = "ghp_" + "A" * 36
        for field in ("text", "cwd"):
            rows = [header(), message(0)]
            if field == "text":
                rows[1]["message"]["content"][0]["text"] = canary
            else:
                rows[0]["cwd"] = "/synthetic/" + canary
                rows[0]["cwd_candidates"] = [rows[0]["cwd"]]
                rows[1]["cwd"] = rows[0]["cwd"]
            response = self.ingest(agy_body(rows))
            self.assertEqual(response.status_code, 422, response.text)
            self.assertEqual((response.status_code, response.json()["error"]), (422, "unmasked_secret"))
            self.assert_empty_sinks()
        body = agy_body()
        body["client"]["host"] = "air"
        self.assertEqual(self.ingest(body).status_code, 403)
        self.assert_empty_sinks()
        self.assertEqual(self.ingest(agy_body(), headers=t.OPERATOR).status_code, 403)
        self.assert_empty_sinks()
        masked = t.session_redact.redact_record(message(0, text=canary), t.KEY)[0]
        self.accept(agy_body([header(), masked]))
        self.assertNotIn(canary, json.dumps(self.docs()))
        self.assertNotIn(canary.encode(), t.arc.decompress(next(iter(self.store.objects.values()))))
        self.receiver.indices.clear()
        self.store.objects.clear()
        self.embedded.clear()
        body = agy_body()
        key = self.accept(body)
        self.accept(body)
        self.assertEqual(len(self.docs()), 2)
        self.assertEqual(len(self.store.objects), 1)
        self.assertEqual(self.session(key)["message_count"], 2)
        offset = body["segment"]["end_offset"]
        append = agy_body([message(2, text="append marker")], offset=offset)
        self.accept(append)
        self.accept(append)
        self.assertEqual(len(self.docs()), 3)
        self.assertEqual(self.session(key)["message_count"], 3)
        for rows in ([header(), message(3)], [message(1)], [message(3, text="valid"), message(2)]):
            before = copy.deepcopy(self.receiver.indices)
            objects = dict(self.store.objects)
            response = self.ingest(agy_body(rows, offset=append["segment"]["end_offset"]))
            self.assertEqual(response.status_code, 422, response.text)
            self.assertEqual(self.receiver.indices, before)
            self.assertEqual(self.store.objects, objects)
        replacement = agy_body([header(), message(0, text="replacement marker")], generation=1)
        self.accept(replacement)
        self.assertEqual([d["text"] for d in self.docs()], ["replacement marker"])
        self.assertEqual(self.search(q="visible", include_headless=True, supported_sources=["agy"]), [])
        self.assertEqual(self.session(key)["title"], "replacement marker")
        self.assertEqual(self.session(key)["archive_generation"], 1)
        self.assertEqual(self.ingest(body).status_code, 409)
        self.assertEqual(self.c.post(t.PREFIX + "/state", json={"session_key": key, "jsonl_exists": False},
                                     headers=t.PRO_DEV).status_code, 200)
        self.assertFalse(self.session(key)["jsonl_exists"])
        self.assertEqual(self.c.post(t.PREFIX + "/state", json={"session_key": key, "jsonl_exists": False},
                                     headers=t.AIR).status_code, 403)
        response = self.c.delete(t.PREFIX + "/session", params={"session_key": key}, headers=t.OPERATOR)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.docs(), [])
        self.assertEqual(self.store.objects, {})
        self.assertEqual(self.preview(key, source_format="agy-text/1").status_code, 404)
        self.assertEqual(self.ingest(replacement).json()["error"], "purged")
        t.sa._PURGED.clear()
        self.assertEqual(self.ingest(replacement).json()["error"], "purged")
        self.assertEqual(self.docs(), [])
        self.assertEqual(self.store.objects, {})

    def test_agy_tombstones_use_existing_shape(self):
        tomb = {"type": "session-search-tombstone", "reason": "unmasked_secret", "kinds": ["jwt"],
                "line_offset": 1}
        body = agy_body([header(), tomb, message(1, "assistant", ASSISTANT_TEXT)])
        key = self.accept(body)
        self.assertEqual([d["text"] for d in self.docs()], [ASSISTANT_TEXT])
        self.assertFalse(self.session(key)["archive_complete"])
        stored = t.arc.decompress(next(iter(self.store.objects.values()))).decode().splitlines()
        self.assertEqual(json.loads(stored[1]), tomb)
        self.accept(agy_body([tomb], offset=body["segment"]["end_offset"]))
        self.assertEqual(self.session(key)["message_count"], 1)

    def test_agy_capability_matches_implementation(self):
        response = self.c.get(t.PREFIX + "/status", headers=t.PRO_DEV)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["sources"], ["claude", "codex", "agy"])
        self.assertEqual(response.json()["source_formats"], {"agy": ["agy-text/1"]})
        self.assertEqual(response.json()["parser_version"], "p3")
        key = self.accept()
        rows = self.search(q="visible", include_headless=True, supported_sources=["agy"])
        self.assertEqual([r["session_key"] for r in rows], [key])
        self.assertEqual([d["text"] for d in self.docs()], [USER_TEXT, ASSISTANT_TEXT])

    def test_legacy_readers_cannot_see_or_restore_agy(self):
        old = []
        for source, pdir, entrypoint in (("claude", t.PDIR, "cli"),
                                         ("codex", "codex-work", "codex-cli")):
            body = t.segment_body([t.line("u-" + source, "shared marker", entrypoint=entrypoint)],
                                  0, pdir=pdir, source=source)
            if source == "codex":
                body["segment"]["lines"] = [json.dumps({
                    "type": "session_meta", "timestamp": "2026-10-01T10:00:00Z",
                    "payload": {"id": t.SID, "cwd": "/work", "source": "cli"}}), json.dumps({
                    "type": "response_item", "timestamp": "2026-10-01T10:00:00Z",
                    "payload": {"type": "message", "role": "user", "content": [
                        {"type": "input_text", "text": "shared marker"}]}})]
                body = t.segment_body(body["segment"]["lines"], 0, pdir=pdir, source=source)
            response = self.ingest(body)
            self.assertEqual(response.status_code, 200, response.text)
            old.append(response.json()["session_key"])
        queries = [{"q": q, "mode": mode, "deep": deep, "include_headless": all_rows,
                    "include_sidechain": all_rows}
                   for q in ("shared", "") for mode in ("lexical", "hybrid")
                   for deep in (False, True) for all_rows in (False, True)]
        baseline = [self.search(**q) for q in queries]
        key = self.accept()
        src = self.session(key)
        for query, expected in zip(queries, baseline):
            with self.subTest(query=query):
                self.assertEqual(self.search(**query), expected)
        for mode in ("lexical", "hybrid"):
            for query in ("shared", ""):
                rows = self.search(q=query, mode=mode, include_headless=True,
                                   supported_sources=["agy"])
                self.assertEqual([r["session_key"] for r in rows], [key])
        rows = self.search(q="shared", include_headless=True,
                           supported_sources=["claude", "codex", "agy"])
        self.assertEqual({r["session_key"] for r in rows}, {*old, key})
        self.assertEqual(self.preview(key).status_code, 409)
        self.assertEqual(self.preview(key).json()["error"], "unsupported_source")
        self.assertEqual(self.preview(key, source_format="agy-text/2").status_code, 409)
        self.assertEqual(self.preview(key, source_format="agy-text/1").status_code, 200)
        for legacy in old:
            self.assertEqual(self.preview(legacy).status_code, 200)
        for forged in (False, True):
            src["archive_complete"] = forged
            for route in ("/archive", "/archive/tool-results"):
                response = self.c.get(t.PREFIX + route, params={"session_key": key}, headers=t.PRO_DEV)
                self.assertEqual(response.status_code, 409)
                self.assertEqual((response.status_code, response.json()["error"]),
                                 (409, "unsupported_source"))
        blob = {"session_key": key, "name": "result.txt", "content": "synthetic", "sha256": "a" * 64}
        response = self.c.post(t.PREFIX + "/blob", json=blob, headers=t.PRO_DEV)
        self.assertEqual((response.status_code, response.json()["error"]), (409, "unsupported_source"))

    def test_source_filter_precedes_candidate_limits(self):
        for i in range(60):
            key = "sk_" + f"{i:032x}"
            self.receiver._idx("memory-session")[key] = ({
                "session_key": key, "project_dir": "agy-" + t.SID,
                "entrypoint": "agy-unknown", "updated_at": "2026-11-29T00:00:00Z"}, 1)
            self.receiver._idx("memory-session-message")[str(i)] = ({
                "session_key": key, "uuid": f"agy:{t.SID}:step:{i}", "text": "shared",
                "interactive": False, "is_sidechain": False}, 1)
        body = t.segment_body([t.line("legacy", "shared")], 0)
        response = self.ingest(body)
        self.assertEqual(response.status_code, 200, response.text)
        key = response.json()["session_key"]
        for mode in ("lexical", "hybrid"):
            for query in ("shared", ""):
                self.assertEqual([r["session_key"] for r in self.search(
                    q=query, mode=mode, include_headless=True, limit=1)], [key])


if __name__ == "__main__":
    unittest.main(verbosity=1)
