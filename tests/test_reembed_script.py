"""docs/reembed.py against a fake Elasticsearch and a fake Voyage (no real service).

Pins the three branches that decide whether data is written: dry run writes nothing and
never calls Voyage, --apply writes the re-embedded copy to the -v4 index using the field
that was embedded (`text` for session messages), and a bulk error aborts the run.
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


class Fake(BaseHTTPRequestHandler):
    log = []
    bulk_errors = False

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        path = self.path
        if path.endswith("/embeddings"):
            req = json.loads(body)
            out = {"data": [{"index": i, "embedding": [9.0]} for i in range(len(req["input"]))]}
            Fake.log.append(("voyage", req["input"]))
        elif path == "/_bulk":
            Fake.log.append(("bulk", body))
            out = {"errors": Fake.bulk_errors, "items": [{"index": {"error": "boom"}}]}
        elif path.startswith("/_search/scroll"):
            out = {"_scroll_id": "s", "hits": {"hits": []}}
        else:
            index = path.split("/")[1].split("?")[0]
            field = "text" if index == "memory-session-message" else "content"
            out = {"_scroll_id": "s", "hits": {"hits": [{"_id": f"{index}-1", "_source": {field: f"doc in {index}", "embedding": [0.0]}}]}}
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

    def run_script(self, *args, bulk_errors=False):
        Fake.log.clear()
        Fake.bulk_errors = bulk_errors
        url = f"http://127.0.0.1:{self.server.server_port}"
        env = {**os.environ, "ES_URL": url, "ES_USER": "u", "ES_PASSWORD": "p",
               "VOYAGE_API_KEY": "k", "VOYAGE_ENDPOINT": url}
        return subprocess.run([sys.executable, str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60)

    def test_dry_run_counts_and_writes_nothing(self):
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(Fake.log, [])
        self.assertIn("memory-fact: 1 docs", r.stdout)
        self.assertIn("written=0", r.stdout)

    def test_apply_writes_reembedded_copy_with_the_embedded_field(self):
        r = self.run_script("--apply")
        self.assertEqual(r.returncode, 0, r.stderr)
        voyage_inputs = [x for kind, x in Fake.log if kind == "voyage"]
        self.assertIn(["doc in memory-session-message"], voyage_inputs)
        self.assertIn(["doc in memory-fact"], voyage_inputs)
        bulks = "".join(x for kind, x in Fake.log if kind == "bulk")
        self.assertIn('"_index": "memory-session-message-v4"', bulks)
        self.assertIn('"embedding": [9.0]', bulks)
        self.assertNotIn('"embedding": [0.0]', bulks)

    def test_bulk_error_aborts_the_run(self):
        r = self.run_script("--apply", bulk_errors=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("bulk errors in memory-fact-v4", r.stderr)


if __name__ == "__main__":
    unittest.main()
