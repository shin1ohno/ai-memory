"""docs/reembed.py against a fake Elasticsearch and a fake Voyage (no real service).

Pins what decides whether data is written or corrupted: dry run writes nothing and never
calls Voyage; --apply writes the re-embedded copy using the embedded field (`text` for
session messages); a bulk error aborts; null text is copied without Voyage; --apply refuses
any model but voyage-4-large whatever EMBEDDING_MODEL says; requests stay under 120000
estimated tokens and 128 inputs; HTTP 429 is retried with bounded backoff; memory-session
is copied to its -v4 name without vectors; Elasticsearch credentials go with the first request.
"""
import json
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "docs/reembed.py"
ES_AUTH = "Basic dTpw"  # u:p, the credentials run_script passes


class Fake(BaseHTTPRequestHandler):
    log = []
    unauthenticated = []  # Elasticsearch paths requested without the credentials
    bulk_errors = False
    docs = None  # index -> list of _source; None = one default doc per index
    voyage_status = None  # answer every embedding request with this HTTP status
    voyage_429 = 0  # answer this many embedding requests with HTTP 429 first

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        path = self.path
        if path.endswith("/embeddings"):
            req = json.loads(body)
            if Fake.voyage_status:
                Fake.log.append(("voyage_status", Fake.voyage_status))
                self.send_response(Fake.voyage_status)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if Fake.voyage_429 > 0:
                Fake.voyage_429 -= 1
                Fake.log.append(("voyage429", req["model"]))
                self.send_response(429)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            Fake.log.append(("model", req["model"]))
            out = {"data": [{"index": i, "embedding": [9.0]} for i in range(len(req["input"]))]}
            Fake.log.append(("voyage", req["input"]))
        elif self.headers.get("Authorization") != ES_AUTH:
            # A challenge, as Elasticsearch sends: a client that waits for it would pass
            # on a small body, so the request itself is recorded and asserted on.
            Fake.unauthenticated.append(path)
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="security"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif path == "/_bulk":
            Fake.log.append(("bulk", body))
            out = {"errors": Fake.bulk_errors, "items": [{"index": {"error": "boom"}}]}
        elif path.startswith("/_search/scroll"):
            out = {"_scroll_id": "s", "hits": {"hits": []}}
        else:
            index = path.split("/")[1].split("?")[0]
            field = "text" if index == "memory-session-message" else "content"
            if Fake.docs is not None:
                srcs = Fake.docs.get(index, [])
            else:
                srcs = [{field: f"doc in {index}"} if index == "memory-session" else {field: f"doc in {index}", "embedding": [0.0]}]
            out = {"_scroll_id": "s", "hits": {"hits": [{"_id": f"{index}-{i}", "_source": d} for i, d in enumerate(srcs)]}}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class Reembed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def run_script(self, *args, bulk_errors=False, docs=None, voyage_429=0, voyage_status=None, env_extra=None):
        Fake.log.clear()
        Fake.unauthenticated.clear()
        Fake.bulk_errors = bulk_errors
        Fake.docs = docs
        Fake.voyage_429 = voyage_429
        Fake.voyage_status = voyage_status
        url = f"http://127.0.0.1:{self.server.server_port}"
        env = {**os.environ, "ES_URL": url, "ES_USER": "u", "ES_PASSWORD": "p",
               "VOYAGE_API_KEY": "k", "VOYAGE_ENDPOINT": url, "REEMBED_BACKOFF_BASE": "0.01",
               **(env_extra or {})}
        return subprocess.run([sys.executable, str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60)

    def test_dry_run_counts_and_writes_nothing(self):
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(Fake.log, [])
        self.assertIn("memory-fact: 1 docs", r.stdout)
        self.assertIn("written=0", r.stdout)

    def test_es_credentials_go_with_the_first_request(self):
        r = self.run_script("--apply", "--model", "voyage-4-large")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue([x for kind, x in Fake.log if kind == "bulk"])
        self.assertEqual(Fake.unauthenticated, [])

    def test_apply_writes_reembedded_copy_with_the_embedded_field(self):
        r = self.run_script("--apply", "--model", "voyage-4-large")
        self.assertEqual(r.returncode, 0, r.stderr)
        voyage_inputs = [x for kind, x in Fake.log if kind == "voyage"]
        self.assertIn(["doc in memory-session-message"], voyage_inputs)
        self.assertIn(["doc in memory-fact"], voyage_inputs)
        bulks = "".join(x for kind, x in Fake.log if kind == "bulk")
        self.assertIn('"_index": "memory-session-message-v4"', bulks)
        self.assertIn('"embedding": [9.0]', bulks)
        self.assertNotIn('"embedding": [0.0]', bulks)

    def test_bulk_error_aborts_the_run(self):
        r = self.run_script("--apply", "--model", "voyage-4-large", bulk_errors=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("bulk errors in memory-fact-v4", r.stderr)

    def test_dry_run_flag_writes_nothing_and_calls_no_voyage(self):
        r = self.run_script("--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(Fake.log, [])
        self.assertIn("memory-session: 1 docs", r.stdout)

    def test_null_and_missing_text_are_empty_and_copied_without_voyage(self):
        docs = {"memory-session-message": [
            {"text": None, "embedding_status": "pending", "embedding": [0.0]},
            {"session_id": "x"},
            {"text": "real", "embedding": [0.0]},
        ]}
        dry = self.run_script(docs=docs)
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("memory-session-message: 3 docs (2 without text", dry.stdout)
        self.assertIn("<= 4 tokens", dry.stdout)
        r = self.run_script("--apply", "--model", "voyage-4-large", docs=docs)
        self.assertEqual(r.returncode, 0, r.stderr)
        inputs = [x for kind, x in Fake.log if kind == "voyage"]
        self.assertEqual(inputs, [["real"]])
        bulk = "".join(x for kind, x in Fake.log if kind == "bulk")
        self.assertIn("memory-session-message-v4", bulk)
        self.assertIn('"embedding_status": "pending"', bulk)
        self.assertIn('"session_id": "x"', bulk)
        self.assertIn('"embedding": [9.0]', bulk)
        self.assertNotIn('"embedding": [0.0]', bulk)  # no old-model vector on the empty-text copy

    def test_apply_refuses_without_explicit_model(self):
        r = self.run_script("--apply", env_extra={"EMBEDDING_MODEL": "voyage-4-large"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--model voyage-4-large", r.stderr)
        self.assertEqual(Fake.log, [])

    def test_apply_refuses_other_model_name(self):
        r = self.run_script("--apply", "--model", "voyage-3-large")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(Fake.log, [])

    def test_apply_sends_voyage_4_large_even_if_env_names_the_old_model(self):
        r = self.run_script("--apply", "--model", "voyage-4-large", env_extra={"EMBEDDING_MODEL": "voyage-3-large"})
        self.assertEqual(r.returncode, 0, r.stderr)
        models = {x for kind, x in Fake.log if kind == "model"}
        self.assertEqual(models, {"voyage-4-large"})

    def test_apply_and_dry_run_together_is_an_error(self):
        r = self.run_script("--apply", "--dry-run", "--model", "voyage-4-large")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(Fake.log, [])

    def test_requests_stay_under_token_and_input_limits(self):
        # 4 x 50000 chars: two fit under 120000, the third must start a new request.
        big = {"memory-fact": [{"content": "a" * 50000} for _ in range(4)]}
        r = self.run_script("--apply", "--model", "voyage-4-large", docs=big)
        self.assertEqual(r.returncode, 0, r.stderr)
        inputs = [x for kind, x in Fake.log if kind == "voyage"]
        self.assertEqual([len(i) for i in inputs], [2, 2])
        for i in inputs:
            self.assertLessEqual(sum(len(t) for t in i), 120000)
        # 130 tiny inputs in one scroll page of 130: split at 128.
        many = {"memory-fact": [{"content": "b"} for _ in range(130)]}
        r = self.run_script("--apply", "--model", "voyage-4-large", docs=many)
        self.assertEqual(r.returncode, 0, r.stderr)
        inputs = [x for kind, x in Fake.log if kind == "voyage"]
        self.assertEqual([len(i) for i in inputs], [128, 2])

    def test_http_429_is_retried_then_succeeds(self):
        r = self.run_script("--apply", "--model", "voyage-4-large", voyage_429=2)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len([1 for kind, _ in Fake.log if kind == "voyage429"]), 2)
        self.assertIn("written=1", r.stdout)

    def test_http_429_retry_is_bounded(self):
        r = self.run_script("--apply", "--model", "voyage-4-large", voyage_429=100)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(len([1 for kind, _ in Fake.log if kind == "voyage429"]), 6)  # 1 + 5 retries
        self.assertNotIn("bulk", [kind for kind, _ in Fake.log])

    def test_other_client_errors_are_not_retried(self):
        r = self.run_script("--apply", "--model", "voyage-4-large", voyage_status=400)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(len([1 for kind, _ in Fake.log if kind == "voyage_status"]), 1)

    def test_request_groups_respects_input_cap(self):
        sys.path.insert(0, str(ROOT / "docs"))
        try:
            import reembed
        finally:
            sys.path.pop(0)
        groups = list(reembed.request_groups([(i, "c") for i in range(130)]))
        self.assertEqual([len(g) for g in groups], [128, 2])

    def test_session_index_is_copied_without_vectors_or_voyage(self):
        docs = {"memory-session": [{"session_id": "s1", "title": "t"}, {"session_id": "s2"}]}
        r = self.run_script("--apply", "--model", "voyage-4-large", docs=docs)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("memory-session: 2 docs", r.stdout)
        self.assertEqual([x for kind, x in Fake.log if kind == "voyage"], [])
        bulk = "".join(x for kind, x in Fake.log if kind == "bulk")
        self.assertIn('"_index": "memory-session-v4"', bulk)
        self.assertIn('"session_id": "s2"', bulk)
        self.assertNotIn("embedding", bulk.split("memory-session-v4", 1)[1])


if __name__ == "__main__":
    unittest.main()
