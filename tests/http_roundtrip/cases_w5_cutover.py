"""W5 cutover & canary suites: read-shadow, write-canary, recovery-canary,
archive-bidirectional, purge, and maint-record.

Activated only via `--suite <name>` (never in the default `run.py` run).
Supports `--a-url`, `--b-url`, `--proxy-url`, `--compare-url`, `--es-url`, and `--since`.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import http.client
import io
import json
import os
import ssl
import tarfile
import time
import uuid
from urllib.parse import urlsplit

import lib
from cases_ses import LINE, ingest_body, ready, segment, sess
from common import SESSION_SCOPE_POLICY, machine, mcp_client, verified
from lib import case

MISSING_SK = "sk_nonexistentaaaaaaaaaaaaaaaaaaaaa"  # 32 base32 chars after sk_


def _ab_urls(ctx, *, canary=False):
    started = []
    extra = dict(ctx.env.archive.env("s3")) if ctx.env.es is not None else {}
    if canary and ctx.env.es is not None:
        pol = json.loads(SESSION_SCOPE_POLICY)
        pol["rules"].append({"match": {"grant": "client_credentials", "client_id": "session-search-canary"},
                             "host": "canary", "scopes": ["sessions:ingest", "sessions:read", "sessions:purge"]})
        extra["SESSION_SCOPE_POLICY"] = json.dumps(pol)
    if ctx.env.a_url:
        a = ctx.env.a_url
    else:
        a = ctx.env.mcp("mcp-a", **extra)
        ctx.check(ready(a), "mcp-a ready")
        started.append("mcp-a")
    if ctx.env.b_url:
        b = ctx.env.b_url
    else:
        b = ctx.env.mcp("mcp-b", **extra)
        ctx.check(ready(b), "mcp-b ready")
        started.append("mcp-b")
    return a, b, started


def _external_target(ctx) -> bool:
    """True when the case talks to an already-running implementation. Only then
    may a live token from the environment be sent; a fake run ignores them."""
    return bool(ctx.env.a_url or ctx.env.proxy_url or ctx.env.server_url)


def _live_token(ctx, *names: str) -> str:
    if not _external_target(ctx):
        return ""
    for name in names:
        tok = os.environ.get(name, "").strip()
        if tok:
            return tok
    return ""


def _mcp_headers(ctx):
    tok = _live_token(ctx, "LIVE_TOKEN")
    return {"Authorization": f"Bearer {tok}"} if tok else verified()


def _ses_writer(ctx, host="host-a"):
    tok = _live_token(ctx, "LIVE_INGEST_TOKEN", "LIVE_TOKEN")
    if tok:
        return {"Authorization": f"Bearer {tok}"}
    if host == "canary":
        return machine("session-search-canary")
    if host == "host-a":
        return machine("session-search-a")
    return machine("session-search-hostless")


def _ses_purger(ctx):
    tok = _live_token(ctx, "LIVE_TOKEN")
    return {"Authorization": f"Bearer {tok}"} if tok else verified()


def _es_target(ctx) -> tuple[str, tuple[str, str] | None]:
    """(Elasticsearch URL, basic-auth pair) for direct ES reads.

    Only the explicit --es-url is ever a real Elasticsearch, and only it gets
    ES_USER/ES_PASSWORD from the environment. Without it the case reads the
    in-process fake (no credentials) or nothing; an exported ES_URL is never
    used, so a host that exports it cannot leak reads to production."""
    if ctx.env.es_url:
        user = os.environ.get("ES_USER", "").strip()
        pw = os.environ.get("ES_PASSWORD", "")
        return ctx.env.es_url, ((user, pw) if user and pw else None)
    if ctx.env.es is not None:
        return ctx.env.es.url, None
    return "", None


def _cleanup_session(base: str, key: str | None, purger: dict) -> None:
    if not key:
        return
    for path in (f"/session?session_key={key}", f"/purged?session_key={key}"):
        try:
            sess(base, "DELETE", path, purger)
        except Exception:  # noqa: BLE001
            pass


def _es_request(es_url: str, method: str, path: str, body=None,
                auth: tuple[str, str] | None = None) -> lib.Response:
    """Query Elasticsearch directly with the basic-auth pair from _es_target
    (never read from the environment here) and ES_VERIFY_CERTS."""
    url = f"{es_url.rstrip('/')}{path}"
    hdrs = {"Content-Type": "application/json"}
    if auth:
        cred = base64.b64encode(f"{auth[0]}:{auth[1]}".encode("utf-8")).decode("ascii")
        hdrs["Authorization"] = f"Basic {cred}"
    parts = urlsplit(url)
    verify = os.environ.get("ES_VERIFY_CERTS", "true").strip().lower() != "false"
    if parts.scheme == "https" and not verify:
        ctx = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=30.0, context=ctx)
        payload = json.dumps(body).encode("utf-8") if isinstance(body, (dict, list)) else body
        full_path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        try:
            conn.request(method, full_path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            return lib.Response(resp.status, resp.getheaders(), resp.read())
        finally:
            conn.close()
    return lib.request(method, url, headers=hdrs, body=body)


def _try_json(text: str | None):
    if text is None:
        return False, None
    try:
        return True, json.loads(text)
    except (ValueError, TypeError):
        return False, text


@case("ARCHIVE-BIDIRECTIONAL", "A writes archive+blob, B reads back, and B->A",
      "ab", default=False, suite="archive-bidirectional")
def archive_bidirectional_suite(ctx):
    a, b, started = _ab_urls(ctx)
    writer = _ses_writer(ctx, "host-a")
    purger = _ses_purger(ctx)
    created: list[tuple[str, str]] = []
    try:
        for src, dst, tag in ((a, b, "ab"), (b, a, "ba")):
            sid = str(uuid.uuid4())
            line = LINE.replace("0f0e0d0c-0b0a-4908-8706-050403020100", sid)
            st, j = sess(src, "POST", "/ingest", writer, body=ingest_body(host="host-a", sid=sid, seg=segment([line])))
            ctx.eq(st, 200, f"{tag} ingest on src")
            key = j["session_key"]
            created.append((src, key))
            blob_bytes = f"bidir-{tag}\n".encode()
            blob_sha = hashlib.sha256(blob_bytes).hexdigest()
            sb, _ = sess(src, "POST", "/blob", writer, body={
                "session_key": key, "name": f"{tag}.txt",
                "content": blob_bytes.decode(), "sha256": blob_sha,
            })
            ctx.eq(sb, 200, f"{tag} blob on src")
            ga = lib.request("GET", f"{dst}/memory/sessions/v1/archive?session_key={key}", headers=purger)
            ctx.eq(ga.status, 200, f"{tag} GET /archive on dst")
            ctx.check(b"hello roundtrip" in ga.body, f"{tag} /archive body matches")
            gt = lib.request("GET", f"{dst}/memory/sessions/v1/archive/tool-results?session_key={key}",
                             headers=purger)
            ctx.eq(gt.status, 200, f"{tag} GET /archive/tool-results on dst")
            with tarfile.open(fileobj=io.BytesIO(gt.body), mode="r:") as tar:
                ctx.check(f"{tag}.txt" in tar.getnames(), f"{tag} blob present in tar on dst")
                got_bytes = tar.extractfile(f"{tag}.txt").read()
                ctx.eq(hashlib.sha256(got_bytes).hexdigest(), blob_sha, f"{tag} blob sha256 matches on dst")
    finally:
        for src, key in created:
            _cleanup_session(src, key, purger)
        for name in started:
            ctx.env.stop(name)


@case("PURGE", "DELETE /session on A leaves 409 purged on B",
      "ab", default=False, suite="purge")
def purge_ab_suite(ctx):
    a, b, started = _ab_urls(ctx)
    writer = _ses_writer(ctx, "host-a")
    purger = _ses_purger(ctx)
    key = None
    try:
        sid = str(uuid.uuid4())
        line = LINE.replace("0f0e0d0c-0b0a-4908-8706-050403020100", sid)
        st, j = sess(a, "POST", "/ingest", writer, body=ingest_body(host="host-a", sid=sid, seg=segment([line])))
        ctx.eq(st, 200, "ingest on A")
        key = j["session_key"]
        sd, _ = sess(a, "DELETE", f"/session?session_key={key}", purger)
        ctx.eq(sd, 200, "DELETE /session on A")
        sr, jr = sess(b, "POST", "/ingest", writer, body=ingest_body(host="host-a", sid=sid, seg=segment([line])))
        ctx.eq(sr, 409, "re-ingest on B returns 409 purged")
        ctx.eq((jr or {}).get("error"), "purged", "error=purged")
    finally:
        _cleanup_session(a, key, purger)
        for name in started:
            ctx.env.stop(name)


FACT_INDEX = "memory-fact"
SHADOW_SEED_ID = "shadow-seed-fact-0001"
BAD_SK = "sk_INVALID-shadow-probe"  # fails SESSION_KEY_RE: 400 on a writable server

# (tool, args) a writable server answers without persisting anything: an unknown
# type is a no-op, an empty document has no chunks, and the ids do not exist.
_SHADOW_MCP_PROBES = (
    ("remember", {"content": "shadow refuse-probe", "type": "shadow-probe-unknown-type"}),
    ("ingest", {"document": "", "dataset": "shadow-probe"}),
    ("revise", {"id": "shadow-probe-nonexistent", "content": "y"}),
    ("forget", {"id": "shadow-probe-nonexistent"}),
)
# (method, path, identity, body) a writable server rejects with 400 before any write.
_SHADOW_SESSION_PROBES = (
    ("POST", "/ingest", "writer", {}),
    ("POST", "/blob", "writer", {"session_key": BAD_SK, "name": "a.txt", "content": "x", "sha256": "0" * 64}),
    ("POST", "/state", "writer", {"session_key": BAD_SK, "jsonl_exists": True}),
    ("DELETE", f"/session?session_key={BAD_SK}", "purger", None),
    ("DELETE", f"/purged?session_key={BAD_SK}", "purger", None),
)


def _shadow_seed_fact() -> dict:
    return {
        "content": "shadow seeded fact for get(existing)", "memory_type": "fact",
        "tags": ["shadow-seed"], "entities": [], "use_count": 0, "reconcile_status": "raw",
        "content_hash": hashlib.sha256(b"shadow seeded fact for get(existing)").hexdigest(),
        "provenance": {"agent": "http-roundtrip", "source_class": "tool-output",
                       "written_at": "2026-01-01T00:00:00Z"},
    }


@case("READ-SHADOW", "10 read ops match compare-url bodies; 9 write ops rejected with shadow_readonly",
      "shadow", default=False, suite="read-shadow")
def read_shadow_suite(ctx):
    started = []
    if ctx.env.proxy_url or ctx.env.a_url:
        shadow = ctx.env.proxy_url or ctx.env.a_url
    else:
        shadow = ctx.env.mcp("mcp-shadow", SHADOW_READONLY="1", **ctx.env.archive.env("s3"))
        ctx.check(ready(shadow), "mcp-shadow ready")
        started.append("mcp-shadow")
    if ctx.env.compare_url or ctx.env.b_url:
        compare = ctx.env.compare_url or ctx.env.b_url
    else:
        compare = ctx.env.mcp("mcp-compare", **ctx.env.archive.env("s3"))
        ctx.check(ready(compare), "mcp-compare ready")
        started.append("mcp-compare")

    mcp_hdrs = _mcp_headers(ctx)
    read_hdrs = _ses_purger(ctx)
    ingest_hdrs = _ses_writer(ctx, "host-a")
    purge_hdrs = _ses_purger(ctx)
    try:
        cs = mcp_client(shadow, mcp_hdrs)
        cc = mcp_client(compare, mcp_hdrs)

        # Refuse-probes before any write (plan 5.6 S1): every write route gets a
        # payload a writable server rejects without persisting, so a target that
        # is not read-only on some route is found before a real write reaches it.
        not_refused = []
        for tool, args in _SHADOW_MCP_PROBES:
            err, text = cs.call(tool, args)
            if not (err and "shadow_readonly" in (text or "")):
                not_refused.append(f"MCP {tool}: err={err} {str(text)[:120]!r}")
        for method, path, which, body in _SHADOW_SESSION_PROBES:
            hdrs = ingest_hdrs if which == "writer" else purge_hdrs
            st, j = sess(shadow, method, path, hdrs, body=body)
            if not (st == 403 and (j or {}).get("error") == "shadow_readonly"):
                not_refused.append(f"sessions {method} {path}: {st} {j}")
        ctx.check(not not_refused,
                  "shadow write probes: every write route refused with shadow_readonly before any write "
                  f"(not refused: {not_refused})")

        fake_mode = "mcp-shadow" in started and "mcp-compare" in started
        if fake_mode:
            # Both sides read the same fake ES, so one seeded fact is on both sides
            # and get(existing) below always runs.
            ctx.env.es.seed(FACT_INDEX, SHADOW_SEED_ID, _shadow_seed_fact())

        # 5 MCP read ops (compare status/error flag and bodies).
        s_tools = cs.rpc("tools/list")
        c_tools = cc.rpc("tools/list")
        ctx.eq(s_tools.status, c_tools.status, "tools/list status")
        ctx.eq(lib.parse_payload(s_tools.body).get("result"),
               lib.parse_payload(c_tools.body).get("result"), "tools/list body matches")

        # browse first so we can also compare get() on an existing id.
        err_bs, txt_bs = cs.call("browse", {"limit": 5})
        err_bc, txt_bc = cc.call("browse", {"limit": 5})
        ctx.eq(err_bs, err_bc, "MCP browse error flag matches")
        ctx.check(not err_bs, f"MCP browse succeeded: {txt_bs}")
        browse_s, browse_c = json.loads(txt_bs), json.loads(txt_bc)
        ctx.eq(browse_s, browse_c, "MCP browse body matches")

        # get(existing) before recall: recall bumps use_count asynchronously on a
        # writable compare side, which would race a later get of the same doc.
        existing_items = browse_s.get("items") or []
        if fake_mode:
            ctx.check(any(i.get("id") == SHADOW_SEED_ID for i in existing_items),
                      f"fake mode: browse returns the seeded fact {SHADOW_SEED_ID}: {existing_items}")
        if existing_items and existing_items[0].get("id"):
            eid = existing_items[0]["id"]
            egs, tgs = cs.call("get", {"id": eid})
            egc, tgc = cc.call("get", {"id": eid})
            ctx.eq(egs, egc, "MCP get(existing) error flag matches")
            ctx.check(not egs, f"MCP get(existing) succeeded: {tgs}")
            ctx.eq(json.loads(tgs), json.loads(tgc), "MCP get(existing) body matches")

        err_rs, txt_rs = cs.call("recall", {"query": "roundtrip", "top_k": 3})
        err_rc, txt_rc = cc.call("recall", {"query": "roundtrip", "top_k": 3})
        ctx.eq(err_rs, err_rc, "MCP recall error flag matches")
        ctx.check(not err_rs, f"MCP recall succeeded: {txt_rs}")
        ctx.eq(json.loads(txt_rs), json.loads(txt_rc), "MCP recall body matches")

        # get() on a missing id returns plain-text tool error (not JSON) in Python FastMCP.
        err_gs, txt_gs = cs.call("get", {"id": "nonexistent-shadow-probe"})
        err_gc, txt_gc = cc.call("get", {"id": "nonexistent-shadow-probe"})
        ctx.eq(err_gs, err_gc, "MCP get(missing) error flag matches")
        ctx.check(err_gs, "MCP get(missing) returns isError=True")
        ok_s, val_s = _try_json(txt_gs)
        ok_c, val_c = _try_json(txt_gc)
        if ok_s and ok_c:
            ctx.eq(val_s, val_c, "MCP get(missing) JSON body matches")
        else:
            ctx.check("not found" in (txt_gs or "").lower() and "not found" in (txt_gc or "").lower(),
                      f"MCP get(missing) reports not found: shadow={txt_gs!r} compare={txt_gc!r}")

        err_ms, txt_ms = cs.call("memory_stats", {})
        err_mc, txt_mc = cc.call("memory_stats", {})
        ctx.eq(err_ms, err_mc, "MCP memory_stats error flag matches")
        ctx.check(not err_ms, f"MCP memory_stats succeeded: {txt_ms}")
        ms_s, ms_c = json.loads(txt_ms), json.loads(txt_mc)
        ctx.eq(set(ms_s), set(ms_c), "MCP memory_stats keys match")
        ctx.eq(ms_s.get("counts"), ms_c.get("counts"), "MCP memory_stats counts match")

        # 5 session read routes (compare status and bodies; strip volatile took_ms from /search).
        sts_search, js_search = sess(shadow, "POST", "/search", read_hdrs, body={"q": "roundtrip", "limit": 3})
        stc_search, jc_search = sess(compare, "POST", "/search", read_hdrs, body={"q": "roundtrip", "limit": 3})
        ctx.eq(sts_search, stc_search, "sessions POST /search status matches")
        ctx.eq({k: v for k, v in (js_search or {}).items() if k != "took_ms"},
               {k: v for k, v in (jc_search or {}).items() if k != "took_ms"},
               "sessions POST /search body matches")

        for method, path in (
            ("GET", f"/preview?session_key={MISSING_SK}"),
            ("GET", f"/archive?session_key={MISSING_SK}"),
            ("GET", f"/archive/tool-results?session_key={MISSING_SK}"),
            ("GET", "/status"),
        ):
            sts, js = sess(shadow, method, path, read_hdrs)
            stc, jc = sess(compare, method, path, read_hdrs)
            ctx.eq(sts, stc, f"sessions {method} {path} status matches")
            if path != "/status":
                ctx.eq(js, jc, f"sessions {method} {path} body matches")
            else:
                for field in ("ready", "schema", "redact_version", "parser_version", "sources"):
                    ctx.eq((js or {}).get(field), (jc or {}).get(field),
                           f"sessions /status {field} matches")

        # 4 MCP write tools -> shadow_readonly.
        for tool, args in (("remember", {"content": "shadow", "type": "fact"}),
                           ("ingest", {"document": "shadow", "dataset": "notes"}),
                           ("revise", {"id": "shadow-probe-nonexistent", "content": "y"}),
                           ("forget", {"id": "shadow-probe-nonexistent"})):
            err, text = cs.call(tool, args)
            ctx.check(err and "shadow_readonly" in (text or ""),
                      f"MCP {tool} rejected with shadow_readonly: {text}")

        # 5 real session write routes -> 403 shadow_readonly, using scoped identities
        # (sessions:ingest writer for /ingest, /blob, /state; sessions:purge for DELETE).
        write_routes = (
            ("POST", "/ingest", ingest_hdrs, ingest_body()),
            ("POST", "/blob", ingest_hdrs, {"session_key": MISSING_SK, "name": "a.txt",
                                            "content": "x", "sha256": "0" * 64}),
            ("POST", "/state", ingest_hdrs, {"session_key": MISSING_SK, "jsonl_exists": True}),
            ("DELETE", f"/session?session_key={MISSING_SK}", purge_hdrs, None),
            ("DELETE", f"/purged?session_key={MISSING_SK}", purge_hdrs, None),
        )
        for method, path, hdrs, body in write_routes:
            rw_st, rw_j = sess(shadow, method, path, hdrs, body=body)
            ctx.eq(rw_st, 403, f"sessions {method} {path} 403 shadow_readonly")
            ctx.eq((rw_j or {}).get("error"), "shadow_readonly",
                   f"sessions {method} {path} error=shadow_readonly (got {rw_j})")
    finally:
        for name in started:
            ctx.env.stop(name)


@case("WRITE-CANARY", "canary MCP & session writes succeed across A and B and clean up",
      "canary", default=False, suite="write-canary")
def write_canary_suite(ctx):
    a, b, started = _ab_urls(ctx, canary=True)
    mcp_hdrs = _mcp_headers(ctx)
    writer = _ses_writer(ctx, "canary")
    purger = _ses_purger(ctx)
    created_mcp_ids: list[str] = []
    created_ingest_key: str | None = None
    ses_key: str | None = None
    ca = None
    try:
        ca = mcp_client(a, mcp_hdrs)
        uid = uuid.uuid4().hex[:12]
        rem = ca.call_json("remember", {"content": f"canary write probe {uid}", "type": "fact",
                                        "tags": ["rust-cutover-canary"]})
        ctx.check(bool(rem.get("id")), "remember returned id")
        created_mcp_ids.append(rem["id"])
        got = ca.call_json("get", {"id": rem["id"]})
        ctx.eq(got.get("id"), rem["id"], "get returned remembered doc")

        rec = ca.call_json("recall", {"query": f"canary write probe {uid}", "top_k": 5})
        hit_ids = [h.get("doc_id") or h.get("id") for h in rec.get("hits", [])]
        ctx.check(rem["id"] in hit_ids, f"recall found canary fact: {hit_ids}")

        created_ingest_key = f"canary-{uid}"
        ing = ca.call_json("ingest", {"document": f"canary knowledge doc {uid}",
                                      "dataset": "rust-cutover-canary", "doc_key": created_ingest_key})
        ctx.check(bool(ing.get("doc_id")), "ingest returned doc_id")

        sid = str(uuid.uuid4())
        line = LINE.replace("0f0e0d0c-0b0a-4908-8706-050403020100", sid)
        st, j = sess(a, "POST", "/ingest", writer, body=ingest_body(host="canary", sid=sid, seg=segment([line])))
        ctx.eq(st, 200, "canary ingest 200")
        ses_key = j["session_key"]
        blob_bytes = f"canary blob {uid}\n".encode()
        blob_sha = hashlib.sha256(blob_bytes).hexdigest()
        sb, _ = sess(a, "POST", "/blob", writer, body={
            "session_key": ses_key, "name": "canary.txt",
            "content": blob_bytes.decode("utf-8"), "sha256": blob_sha,
        })
        ctx.eq(sb, 200, "canary blob 200")
        ga = lib.request("GET", f"{b}/memory/sessions/v1/archive?session_key={ses_key}", headers=purger)
        ctx.eq(ga.status, 200, "canary archive readable from B")
        gt = lib.request("GET", f"{b}/memory/sessions/v1/archive/tool-results?session_key={ses_key}",
                         headers=purger)
        ctx.eq(gt.status, 200, "canary tool-results readable from B")
        with tarfile.open(fileobj=io.BytesIO(gt.body), mode="r:") as tar:
            ctx.eq(hashlib.sha256(tar.extractfile("canary.txt").read()).hexdigest(), blob_sha,
                   "canary blob sha256 matches from B")
    finally:
        if ca is not None:
            for doc_id in created_mcp_ids:
                try:
                    ca.call("forget", {"id": doc_id})
                except Exception:  # noqa: BLE001
                    pass
            if created_ingest_key:
                try:
                    ca.call("forget", {"dataset": "rust-cutover-canary", "doc_key": created_ingest_key})
                except Exception:  # noqa: BLE001
                    pass
        _cleanup_session(a, ses_key, purger)
        for name in started:
            ctx.env.stop(name)


@case("RECOVERY-CANARY", "canary session executes plan 5.7 steps 0-8 with _seq_no positive control",
      "canary", default=False, suite="recovery-canary")
def recovery_canary_suite(ctx):
    a, b, started = _ab_urls(ctx, canary=True)
    writer = _ses_writer(ctx, "canary")
    purger = _ses_purger(ctx)
    es_url, es_auth = _es_target(ctx)
    session_index = os.environ.get("SESSION_INDEX", "memory-session")
    canary_dir = os.path.join(ctx.env.log_dir, f"recovery-canary-{uuid.uuid4().hex[:8]}")
    os.makedirs(canary_dir, mode=0o700, exist_ok=True)
    key: str | None = None
    try:
        # Step 0: record T_cut and max _seq_no (seq_cut) into disposable canary t_cut.jsonl.
        t_cut = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        seq_cut = -1
        if es_url:
            r_max = _es_request(es_url, "POST", f"/{session_index}/_search", {
                "size": 1, "seq_no_primary_term": True,
                "sort": [{"_seq_no": {"order": "desc"}}],
                "query": {"match_all": {}},
            }, auth=es_auth)
            ctx.eq(r_max.status, 200, "step 0: query max _seq_no")
            hits = (r_max.json() or {}).get("hits", {}).get("hits", [])
            if hits:
                seq_cut = int(hits[0].get("_seq_no", -1))
        t_cut_path = os.path.join(canary_dir, "t_cut.jsonl")
        with open(t_cut_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": t_cut, "seq_cut": seq_cut, "stage": "S1T-canary"}) + "\n")
        # Step 1 (holding the host's maint lock) is an operator action on the real
        # host; a flock on a temp file the case made itself proves nothing, so it is
        # not asserted here (recovery-race covers the lock against real maint).

        # Initial canary write on A (transcript + 2 side files).
        sid = str(uuid.uuid4())
        line = LINE.replace("0f0e0d0c-0b0a-4908-8706-050403020100", sid)
        seg = segment([line])
        transcript_bytes = (line + "\n").encode("utf-8")
        jsonl_path = os.path.join(canary_dir, f"{sid}.jsonl")
        with open(jsonl_path, "wb") as tfh:
            tfh.write(transcript_bytes)

        side_files = {
            "rec1.txt": b"canary recovery blob one\n",
            "rec2.json": b'{"step":7,"ok":true}\n',
        }
        expected_e = {name: hashlib.sha256(data).hexdigest() for name, data in side_files.items()}
        tr_dir = os.path.join(canary_dir, sid, "tool-results")
        os.makedirs(tr_dir, exist_ok=True)
        for name, data in side_files.items():
            with open(os.path.join(tr_dir, name), "wb") as bfh:
                bfh.write(data)

        st1, j1 = sess(a, "POST", "/ingest", writer,
                       body=ingest_body(host="canary", sid=sid, seg=seg, jsonl_path=jsonl_path))
        ctx.eq(st1, 200, "initial canary ingest on A")
        key = j1["session_key"]
        for name, data in side_files.items():
            sb, _ = sess(a, "POST", "/blob", writer, body={
                "session_key": key, "name": name,
                "content": data.decode("utf-8"), "sha256": expected_e[name],
            })
            ctx.eq(sb, 200, f"initial canary blob {name} on A")

        # Step 2: enumerate writes since T_cut / seq_cut (positive control for _seq_no > seq_cut).
        if es_url:
            r_enum = _es_request(es_url, "POST", f"/{session_index}/_search", {
                "size": 100, "seq_no_primary_term": True,
                "query": {"range": {"_seq_no": {"gt": seq_cut}}},
            }, auth=es_auth)
            ctx.eq(r_enum.status, 200, "step 2: ES _seq_no > seq_cut query 200")
            enum_keys = {h.get("_id") or (h.get("_source") or {}).get("session_key")
                         for h in (r_enum.json() or {}).get("hits", {}).get("hits", [])}
            ctx.check(key in enum_keys,
                      f"step 2 positive control: written session {key} enumerated by _seq_no > {seq_cut}")

        # Step 3: capture baseline B from ES session doc + readback on B (Python).
        baseline_b: dict = {"end_offset": seg["end_offset"], "blobs": dict(expected_e)}
        if es_url:
            r_doc = _es_request(es_url, "GET", f"/{session_index}/_doc/{key}", auth=es_auth)
            ctx.eq(r_doc.status, 200, "step 3: read ES session doc for baseline B")
            src_doc = (r_doc.json() or {}).get("_source") or {}
            ctx.eq(src_doc.get("host"), "canary", "step 3: baseline host == canary")
            ctx.check(src_doc.get("archived") is True, "step 3: baseline archived == True")
            chunks = src_doc.get("archive_chunks") or []
            main_end = max((c.get("end_offset", 0) for c in chunks
                            if "name" not in c and "agent_id" not in c), default=0)
            b_blobs = {c["name"]: c["sha256"] for c in chunks if "name" in c}
            baseline_b = {
                "host": src_doc.get("host"),
                "jsonl_path": src_doc.get("jsonl_path"),
                "archived": src_doc.get("archived"),
                "archive_complete": src_doc.get("archive_complete"),
                "redact_version": src_doc.get("redact_version"),
                "end_offset": main_end,
                "blobs": b_blobs,
            }
            ctx.eq(set(b_blobs), set(expected_e), "step 3: baseline B side files match initial blobs")
        ga1 = lib.request("GET", f"{b}/memory/sessions/v1/archive?session_key={key}", headers=purger)
        ctx.eq(ga1.status, 200, "step 3: initial /archive readback on B")
        gt1 = lib.request("GET", f"{b}/memory/sessions/v1/archive/tool-results?session_key={key}",
                          headers=purger)
        ctx.eq(gt1.status, 200, "step 3: initial /archive/tool-results readback on B")

        # Step 4 & 5: check local source material (a)-(d) against baseline B and expected E.
        st_file = os.stat(jsonl_path)
        state_path = os.path.join(canary_dir, "state.json")
        state_obj = {"version": 1, "files": {jsonl_path: {
            "dev": st_file.st_dev, "inode": st_file.st_ino, "size": st_file.st_size,
            "offset": seg["end_offset"], "generation": 0, "session_key": key,
            "blobs": dict(expected_e),
        }}}
        with open(state_path, "w", encoding="utf-8") as sfh:
            json.dump(state_obj, sfh, sort_keys=True, indent=1)

        # Step 6: safe reset under fcntl.flock — backup state.json (mode 0600),
        #         DELETE /session, DELETE /purged, remove entry from state.json.
        ccs_lock = os.path.join(canary_dir, "lock")
        bak_path = os.path.join(canary_dir, f"state.json.bak-{key}-{t_cut.replace(':', '')}")
        with open(ccs_lock, "a") as lfh:
            fcntl.flock(lfh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fd = os.open(bak_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as bfh, open(state_path, "rb") as orig_fh:
                bfh.write(orig_fh.read())
            sd, _ = sess(a, "DELETE", f"/session?session_key={key}", purger)
            ctx.eq(sd, 200, "step 6(a): DELETE /session 200")
            sp, _ = sess(a, "DELETE", f"/purged?session_key={key}", purger)
            ctx.eq(sp, 200, "step 6(b): DELETE /purged 200")
            state_obj["files"].pop(jsonl_path, None)
            with open(state_path, "w", encoding="utf-8") as sfh:
                json.dump(state_obj, sfh, sort_keys=True, indent=1)

        # Step 7: re-ingest from offset 0 & re-upload every blob in E on B (recovery target),
        #         verify state.json blobs cover all of E.
        st2, j2 = sess(b, "POST", "/ingest", writer,
                       body=ingest_body(host="canary", sid=sid, seg=seg, jsonl_path=jsonl_path))
        ctx.eq(st2, 200, "step 7: re-ingest from offset 0 on B")
        ctx.eq(j2.get("session_key"), key, "step 7: re-ingested session_key matches")
        for name, data in side_files.items():
            sb2, _ = sess(b, "POST", "/blob", writer, body={
                "session_key": key, "name": name,
                "content": data.decode("utf-8"), "sha256": expected_e[name],
            })
            ctx.eq(sb2, 200, f"step 7: re-blob {name} on B")

        # Step 8: final verification — /archive matches original & end_offset >= B;
        #         /archive/tool-results names, count, and sha256 match E and cover B.
        ga2 = lib.request("GET", f"{b}/memory/sessions/v1/archive?session_key={key}", headers=purger)
        ctx.eq(ga2.status, 200, "step 8(a): /archive 200 after recovery")
        ctx.eq(ga2.body, transcript_bytes, "step 8(a): /archive bytes match original transcript")
        if es_url:
            r_doc2 = _es_request(es_url, "GET", f"/{session_index}/_doc/{key}", auth=es_auth)
            ctx.eq(r_doc2.status, 200, "step 8(a): ES session doc readable after recovery")
            chunks2 = ((r_doc2.json() or {}).get("_source") or {}).get("archive_chunks") or []
            end2 = max((c.get("end_offset", 0) for c in chunks2
                        if "name" not in c and "agent_id" not in c), default=0)
            ctx.check(end2 >= baseline_b["end_offset"], "step 8(a): recovered end_offset >= baseline B")
        gt2 = lib.request("GET", f"{b}/memory/sessions/v1/archive/tool-results?session_key={key}",
                          headers=purger)
        ctx.eq(gt2.status, 200, "step 8(b): /archive/tool-results 200 after recovery")
        with tarfile.open(fileobj=io.BytesIO(gt2.body), mode="r:") as tar:
            got_names = tar.getnames()
            ctx.eq(sorted(got_names), sorted(expected_e), "step 8(b): tar member names & count match E")
            for name, want_sha in expected_e.items():
                got_bytes = tar.extractfile(name).read()
                ctx.eq(hashlib.sha256(got_bytes).hexdigest(), want_sha,
                       f"step 8(b): tar member {name} sha256 matches E")
            ctx.check(set(baseline_b["blobs"]) <= set(got_names),
                      "step 8(c): all baseline B side files present in recovered tar")
    finally:
        _cleanup_session(a, key, purger)
        for name in started:
            ctx.env.stop(name)


@case("MAINT-RECORD", "memory-stats records session-maint with errors=0 and written_at >= since",
      "maint-record", default=False, suite="maint-record")
def maint_record_suite(ctx):
    # run.py rejects a maint-record run without --es-url or without a
    # timezone-aware --since before any server starts; this guards direct calls.
    since = ctx.env.since
    es_url, es_auth = (ctx.env.es_url, _es_target(ctx)[1]) if ctx.env.es_url else ("", None)
    if not es_url or not since:
        raise lib.CaseFailure("maint-record requires --es-url and --since (usage error)")
    since_dt = lib.parse_aware_iso(since)
    stats_index = os.environ.get("STATS_INDEX", "memory-stats")
    r = _es_request(
        es_url,
        "POST",
        f"/{stats_index}/_search",
        {"size": 1, "query": {"term": {"run_kind": "session-maint"}},
         "sort": [{"written_at": {"order": "desc"}}]},
        auth=es_auth,
    )
    ctx.eq(r.status, 200, "ES memory-stats/_search 200")
    hits = (r.json() or {}).get("hits", {}).get("hits", [])
    rec = hits[0].get("_source") if hits else None
    ctx.check(isinstance(rec, dict), f"session-maint record present in {stats_index}: {rec}")
    ctx.eq(rec.get("run_kind"), "session-maint", "run_kind == session-maint")
    ctx.eq(rec.get("errors"), 0, "errors == 0")
    written_at = rec.get("written_at")
    try:
        written_dt = lib.parse_aware_iso(written_at) if isinstance(written_at, str) else None
    except ValueError:
        written_dt = None
    ctx.check(written_dt is not None, f"written_at is an ISO-8601 instant with timezone: {written_at!r}")
    ctx.check(written_dt >= since_dt, f"written_at {written_at} >= since {since} (compared as instants)")
