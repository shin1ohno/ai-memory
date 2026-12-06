#!/usr/bin/env python3
"""Copy every document to its -v4 index with a fresh embedding. Dry run by default.

Procedure and rollback: docs/embedding-model-upgrade.md. Needs ES_URL, ES_USER,
ES_PASSWORD and VOYAGE_API_KEY in the environment (EMBEDDING_MODEL selects the model).
"""
import json
import os
import ssl
import sys
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "memory-keeper"))
import voyage_client  # noqa: E402

# source index: (destination index, field that was embedded). Session messages embed `text`
# (sessions_app.py caps it at EMBED_TEXT_CAP bytes; this copy sends the stored text as is).
PAIRS = {
    "memory-fact": ("memory-fact-v4", "content"),
    "memory-knowledge": ("memory-knowledge-v4", "content"),
    "memory-episode": ("memory-episode-v4", "content"),
    "memory-session-message": ("memory-session-message-v4", "text"),
}
ES = os.environ["ES_URL"].rstrip("/")
APPLY = "--apply" in sys.argv

# Certificate verification stays on; point SSL_CERT_FILE at the cluster CA if it is self-signed.
ctx = ssl.create_default_context()
pw = urllib.request.HTTPPasswordMgrWithDefaultRealm()
pw.add_password(None, ES, os.environ["ES_USER"], os.environ["ES_PASSWORD"])
opener = urllib.request.build_opener(
    urllib.request.HTTPBasicAuthHandler(pw), urllib.request.HTTPSHandler(context=ctx)
)


def es(method, path, body=None, ndjson=False):
    data = body if ndjson else (json.dumps(body).encode() if body is not None else None)
    ctype = "application/x-ndjson" if ndjson else "application/json"
    req = urllib.request.Request(ES + path, data=data, method=method, headers={"Content-Type": ctype})
    return json.load(opener.open(req))


total = 0
for src, (dst, field) in PAIRS.items():
    page = es("POST", f"/{src}/_search?scroll=5m", {"size": 128, "query": {"match_all": {}}})
    docs = written = chars = 0
    while page["hits"]["hits"]:
        hits = page["hits"]["hits"]
        docs += len(hits)
        chars += sum(len(h["_source"].get(field, "")) for h in hits)
        if APPLY:
            vecs = voyage_client.embed_documents([h["_source"][field] for h in hits])
            lines = []
            for h, v in zip(hits, vecs):
                lines.append(json.dumps({"index": {"_index": dst, "_id": h["_id"]}}))
                lines.append(json.dumps({**h["_source"], "embedding": v}))
            res = es("POST", "/_bulk", ("\n".join(lines) + "\n").encode(), ndjson=True)
            if res["errors"]:
                raise SystemExit(f"bulk errors in {dst}: {res['items'][:3]}")
            written += len(hits)
        page = es("POST", "/_search/scroll", {"scroll": "5m", "scroll_id": page["_scroll_id"]})
    total += chars
    print(f"{src}: {docs} docs, <= {chars} tokens (1 char = 1 token upper bound), written={written}")
print(f"total <= {total} tokens, <= ${total / 1e6 * 0.12:.2f} at $0.12/M (first 200M tokens free)")
