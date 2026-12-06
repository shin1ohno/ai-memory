#!/usr/bin/env python3
"""Copy every document to its -v4 index with a fresh embedding. Dry run by default.

Procedure and rollback: docs/embedding-model-upgrade.md. Needs ES_URL, ES_USER,
ES_PASSWORD and VOYAGE_API_KEY in the environment. --apply also needs --model
voyage-4-large: the script sends that name itself and ignores EMBEDDING_MODEL, so an
environment still naming the old model cannot fill the -v4 indices with old vectors.
"""
import argparse
import base64
import json
import os
import ssl
import sys
import time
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
    # No vectors: copied as is, Voyage is never called for it (field None).
    "memory-session": ("memory-session-v4", None),
}
TARGET_MODEL = "voyage-4-large"
MAX_REQUEST_TOKENS = 120000  # Voyage's per-request limit; 1 char = 1 token upper bound
MAX_REQUEST_INPUTS = 128  # documented batch size (voyage_client.embed_documents)
RETRY_429 = 5  # retries after the first attempt; waits base * 2**n seconds


def parse_args(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--apply", action="store_true", help="write the -v4 indices (default: dry run)")
    ap.add_argument("--dry-run", action="store_true", help="read and count only (the default)")
    ap.add_argument("--model", help=f"required with --apply; must be {TARGET_MODEL}")
    args = ap.parse_args(argv)
    if args.apply and args.dry_run:
        ap.error("--apply and --dry-run are mutually exclusive")
    if args.apply and args.model != TARGET_MODEL:
        ap.error(f"--apply needs --model {TARGET_MODEL} (got {args.model!r}); EMBEDDING_MODEL is ignored")
    return args


def text_of(source, field):
    """Source field as text; null or missing (and field None) counts as empty."""
    return source.get(field) or ""


def request_groups(items):
    """Split (hit, text) pairs so a request has <= MAX_REQUEST_INPUTS inputs and
    <= MAX_REQUEST_TOKENS estimated tokens. A single text over the limit goes alone
    (Voyage truncates by default)."""
    group, tokens = [], 0
    for item in items:
        n = len(item[1])
        if group and (len(group) >= MAX_REQUEST_INPUTS or tokens + n > MAX_REQUEST_TOKENS):
            yield group
            group, tokens = [], 0
        group.append(item)
        tokens += n
    if group:
        yield group


def embed_with_retry(voyage_client, texts):
    base = float(os.environ.get("REEMBED_BACKOFF_BASE", "2"))
    for attempt in range(RETRY_429):
        try:
            return voyage_client.embed_documents(texts)
        except voyage_client.VoyageUnavailable as exc:
            if getattr(exc.__cause__, "code", None) != 429:
                raise
            time.sleep(base * 2**attempt)
    return voyage_client.embed_documents(texts)  # last attempt: a 429 now propagates


def main(argv):
    args = parse_args(argv)
    apply_ = args.apply
    if apply_:
        # The model sent is fixed here, whatever the environment says.
        os.environ["EMBEDDING_MODEL"] = args.model
    es_url = os.environ["ES_URL"].rstrip("/")
    ctx = ssl.create_default_context()  # verification stays on; SSL_CERT_FILE for a private CA
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    # Sent with the first request, not after a 401 challenge: Elasticsearch answers an
    # unauthenticated request and closes the connection while a large _bulk body is
    # still being sent, so the challenge never reaches urllib.
    cred = f"{os.environ['ES_USER']}:{os.environ['ES_PASSWORD']}".encode()
    auth = "Basic " + base64.b64encode(cred).decode()

    def es(method, path, body=None, ndjson=False):
        data = body if ndjson else (json.dumps(body).encode() if body is not None else None)
        ctype = "application/x-ndjson" if ndjson else "application/json"
        req = urllib.request.Request(es_url + path, data=data, method=method,
                                     headers={"Content-Type": ctype, "Authorization": auth})
        return json.load(opener.open(req))

    total = 0
    for src, (dst, field) in PAIRS.items():
        page = es("POST", f"/{src}/_search?scroll=5m", {"size": 128, "query": {"match_all": {}}})
        docs = written = chars = empty = 0
        while page["hits"]["hits"]:
            hits = page["hits"]["hits"]
            docs += len(hits)
            texts = [text_of(h["_source"], field) for h in hits]
            chars += sum(len(t) for t in texts)
            empty += sum(1 for t in texts if not t)
            if apply_:
                vec = {}
                todo = [(h, t) for h, t in zip(hits, texts) if t]
                for group in request_groups(todo):
                    for (h, _), v in zip(group, embed_with_retry(voyage_client, [t for _, t in group])):
                        vec[h["_id"]] = v
                lines = []
                for h in hits:
                    lines.append(json.dumps({"index": {"_index": dst, "_id": h["_id"]}}))
                    doc = dict(h["_source"])
                    doc.pop("embedding", None)  # never carry an old-model vector over
                    if h["_id"] in vec:
                        doc["embedding"] = vec[h["_id"]]
                    lines.append(json.dumps(doc))
                res = es("POST", "/_bulk", ("\n".join(lines) + "\n").encode(), ndjson=True)
                if res["errors"]:
                    raise SystemExit(f"bulk errors in {dst}: {res['items'][:3]}")
                written += len(hits)
            page = es("POST", "/_search/scroll", {"scroll": "5m", "scroll_id": page["_scroll_id"]})
        total += chars
        print(f"{src}: {docs} docs ({empty} without text, copied without embedding), "
              f"<= {chars} tokens (1 char = 1 token upper bound), written={written}")
    print(f"total <= {total} tokens, <= ${total / 1e6 * 0.12:.2f} at $0.12/M (first 200M tokens free)")


if __name__ == "__main__":
    main(sys.argv[1:])
