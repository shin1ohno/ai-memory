"""The embedding model and its vector dimension must agree everywhere they are set.

The model name lives in three files (server client, keeper client, generated env) and
the dimension in the index mappings, the server, the keeper and the env generator.
Vectors from different models are not comparable (Voyage documents compatibility only
inside the 4 series), so a default that drifts in one file silently mixes spaces.
The Voyage endpoint is a local fake server; the real API is never called.
"""
import asyncio
import importlib.util
import json
import os
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_MODEL = "voyage-4-large"
# docs.voyageai.com/docs/embeddings: output_dimension values voyage-4-large accepts.
MODEL_DIMENSIONS = {"voyage-4-large": {256, 512, 1024, 2048}}


class _Fake(BaseHTTPRequestHandler):
    bodies = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).bodies.append(body)
        out = json.dumps({"data": [{"index": i, "embedding": [0.0]} for i in range(len(body["input"]))]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


def mapping_dims():
    dims = {}
    for path in sorted((ROOT / "es-indices-v2").glob("*.json")):
        def walk(node):
            if isinstance(node, dict):
                if node.get("type") == "dense_vector":
                    dims.setdefault(path.name, set()).add(node["dims"])
                for v in node.values():
                    walk(v)
        walk(json.loads(path.read_text()))
    return dims


class EmbeddingModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _Fake)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.saved = dict(os.environ)
        for k in ("EMBEDDING_MODEL", "EMBEDDING_DIMENSIONS", "EMBEDDING_PROVIDER"):
            os.environ.pop(k, None)
        os.environ["VOYAGE_API_KEY"] = "test-key"
        os.environ["VOYAGE_ENDPOINT"] = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        os.environ.clear()
        os.environ.update(cls.saved)

    def setUp(self):
        _Fake.bodies.clear()

    def server_body(self):
        spec = importlib.util.spec_from_file_location("voyage_under_test", ROOT / "memory-mcp/voyage.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        asyncio.run(mod.embed_query("q"))
        return _Fake.bodies[-1]

    def keeper_body(self):
        spec = importlib.util.spec_from_file_location("keeper_voyage_under_test", ROOT / "memory-keeper/voyage_client.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.embed_query("q")
        return _Fake.bodies[-1]

    def env_values(self):
        text = (ROOT / "generate_env_v2.sh").read_text()
        return {k: re.search(rf"^{k}=(\S+)$", text, re.M).group(1) for k in ("EMBEDDING_MODEL", "EMBEDDING_DIMENSIONS")}

    def test_default_model_is_the_same_in_all_three_files(self):
        self.assertEqual(self.server_body()["model"], EXPECTED_MODEL)
        self.assertEqual(self.keeper_body()["model"], EXPECTED_MODEL)
        self.assertEqual(self.env_values()["EMBEDDING_MODEL"], EXPECTED_MODEL)

    def test_default_dimension_matches_every_index_mapping(self):
        dims = mapping_dims()
        self.assertEqual(len(dims), 4, dims)  # fact, knowledge, episode, session-message
        configured = {
            "server": self.server_body()["output_dimension"],
            "keeper": self.keeper_body()["output_dimension"],
            "env": int(self.env_values()["EMBEDDING_DIMENSIONS"]),
            "es_backend": int(re.search(r'"EMBEDDING_DIMENSIONS",\s*"(\d+)"', (ROOT / "memory-mcp/es_backend.py").read_text()).group(1)),
        }
        for name, mapped in dims.items():
            for who, value in configured.items():
                with self.subTest(index=name, config=who):
                    self.assertEqual(mapped, {value})

    def test_configured_dimension_is_one_the_model_supports(self):
        for name, mapped in mapping_dims().items():
            with self.subTest(index=name):
                self.assertLessEqual(mapped, MODEL_DIMENSIONS[EXPECTED_MODEL])

    def test_env_model_override_still_reaches_both_clients(self):
        os.environ["EMBEDDING_MODEL"] = "voyage-3-large"
        try:
            self.assertEqual(self.server_body()["model"], "voyage-3-large")
            self.assertEqual(self.keeper_body()["model"], "voyage-3-large")
        finally:
            os.environ.pop("EMBEDDING_MODEL")


if __name__ == "__main__":
    unittest.main()
