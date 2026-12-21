"""#38 RemaskRollback 5 cases for C-MAINT-1 (--suite maint).

Matches memory-mcp/test_sessions_maint.py:485-557 (988a798) across both Python
and Rust session-maint implementations, without asserting Python-specific log
wording. Every case asserts the observed S3 rewrite+rollback PUT trace and ES
doc PUT count so a no-op ("remask-never") implementation cannot pass.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time

import fake_archive as fa
import lib
from cases_ses import ready
from common import verified
from lib import case

SI = "memory-session"
MI = "memory-session-message"
SECRET = "sk-" + "ant-api03-" + "roundtripsecret1234567890"  # split: no source line holds a key-shaped literal
SECRET_LINE = json.dumps({"type": "user", "message": {"content": f"token {SECRET}"}}) + "\n"
BLOB_BYTES = f"tool output {SECRET}\n".encode("utf-8")


def _iso_recent():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))


def _seed_remask_session(ctx, key="sk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"):
    es = ctx.env.es
    arc = ctx.env.archive
    es.reset_data()
    es.clear()
    es.mode.clear()
    arc.reset()
    for name in (SI, MI, "memory-stats"):
        es.indices[name] = {"def": None, "docs": {}, "seq": {}}

    main_obj = f"sessions/host-a/{key}/g0/000000000000.jsonl.zst"
    blob_obj = f"sessions/host-a/{key}/tool-results/t1.txt.zst"
    main_raw = SECRET_LINE.encode("utf-8")
    orig_main = fa.frame(main_raw)
    orig_blob = fa.frame(BLOB_BYTES)
    arc.put("s3", main_obj, orig_main)
    arc.put("s3", blob_obj, orig_blob)

    now = _iso_recent()
    es.seed(SI, key, {
        "session_key": key,
        "host": "host-a",
        "project": "-work-roundtrip",
        "session_id": "11111111-2222-4333-8444-555555555555",
        "title": f"remask {SECRET}",
        "started_at": now,
        "updated_at": now,
        "archived": True,
        "archive_complete": True,
        "generation": 0,
        "offset": len(main_raw),
        "archive_bytes": len(main_raw),
        "redact_version": "r0",
        "archive_chunks": [
            {"generation": 0, "offset": 0, "end_offset": len(main_raw), "bytes": len(main_raw),
             "archived": True, "sha256": hashlib.sha256(main_raw).hexdigest()},
            {"name": "t1.txt", "bytes": len(BLOB_BYTES),
             "sha256": hashlib.sha256(BLOB_BYTES).hexdigest()},
        ],
    })
    es.seed(MI, f"{key}:0", {
        "session_key": key,
        "host": "host-a",
        "msg_index": 0,
        "role": "user",
        "text": f"see {SECRET}",
        "redact_version": "r0",
        "embedding_status": "done",
    })
    key_file = os.path.join(ctx.env.log_dir, "redact.key")
    with open(key_file, "w", encoding="utf-8") as fh:
        fh.write("hmac-key-for-tests\n")
    return key, key_file, main_obj, blob_obj, orig_main, orig_blob


def _run_maint(ctx, key_file):
    spec = ctx.env.maint_spec()
    mapping = {"repo": lib.REPO, "port": 0}
    env = ctx.env.mcp_env(**ctx.env.archive.env("s3"))
    for k, v in spec.get("env", {}).items():
        env[k] = v.format(**mapping)
    env["SESSION_REDACT_KEY_FILE"] = key_file
    env["SESSION_MAINT_LOCK"] = os.path.join(ctx.env.log_dir, "maint38.lock")
    argv = lib.expand(spec["argv"], mapping) + ["run"]
    r = subprocess.run(argv, cwd=spec["cwd"].format(**mapping), env=env,
                       capture_output=True, text=True, timeout=60)
    summary = {}
    for ln in reversed((r.stdout + "\n" + r.stderr).splitlines()):
        ln = ln.strip()
        if ln.startswith("SESSION-MAINT {"):
            summary = json.loads(ln[len("SESSION-MAINT "):])
            break
        if ln.startswith("{"):
            summary = json.loads(ln)
            break
    stats = list(ctx.env.es.indices["memory-stats"]["docs"].values())
    return r, summary, (stats[-1] if stats else {})


def _assert_rewrite_then_rollback(ctx, obj_name: str, orig_bytes: bytes, label: str):
    puts = ctx.env.archive.taken(lambda o: o.op == "put" and o.name == obj_name)
    ctx.eq(len(puts), 2, f"{label}: 1 rewrite PUT + 1 rollback PUT")
    ctx.eq(puts[0].status, 200, f"{label}: rewrite PUT 200")
    ctx.check(puts[0].body != orig_bytes, f"{label}: rewrite PUT changed bytes")
    ctx.eq(puts[1].status, 200, f"{label}: rollback PUT 200")
    ctx.eq(puts[1].body, orig_bytes, f"{label}: rollback PUT restored exact original bytes")


def _assert_archive_readable(ctx, key, *, expect_blob_status=200):
    env = ctx.env.archive.env("s3")
    base = ctx.env.mcp("mcp-remask-verify", **env)
    try:
        ctx.check(ready(base), "verify server ready")
        r1 = lib.request("GET", f"{base}/memory/sessions/v1/archive?session_key={key}", headers=verified())
        ctx.eq(r1.status, 200, "GET /archive readable after rollback")
        ctx.check(SECRET.encode("utf-8") in r1.body, "original secret intact in /archive after rollback")
        r2 = lib.request("GET", f"{base}/memory/sessions/v1/archive/tool-results?session_key={key}", headers=verified())
        ctx.eq(r2.status, expect_blob_status, f"GET /archive/tool-results status {expect_blob_status}")
    finally:
        ctx.env.stop("mcp-remask-verify")


@case("C-MAINT-1", "#38 case 1: session doc PUT 500 restores objects", "maint38",
      default=False, suite="maint")
def maint38_es_500_restores_objects(ctx):
    key, key_file, main_obj, blob_obj, orig_main, orig_blob = _seed_remask_session(ctx)
    before = dict(ctx.env.archive.objects)
    ctx.env.es.mode["fail_rule"] = (lambda rec: rec.method == "PUT" and f"/{SI}/_doc/{key}" in rec.path, 500)
    try:
        r, summary, rec = _run_maint(ctx, key_file)
    finally:
        ctx.env.es.mode.clear()
        ctx.env.archive.mode.clear()
    es_puts = ctx.env.es.taken(lambda q: q.method == "PUT" and f"/{SI}/_doc/{key}" in q.path)
    ctx.check(len(es_puts) >= 1, "session doc conditional PUT attempted")
    _assert_rewrite_then_rollback(ctx, main_obj, orig_main, "case1 main")
    _assert_rewrite_then_rollback(ctx, blob_obj, orig_blob, "case1 blob")
    ctx.eq(len(ctx.env.archive.taken(lambda o: o.op == "put")), 4, "total 4 S3 PUTs")
    ctx.eq(r.returncode, 1, "exit 1 on ES 500")
    ctx.eq(rec.get("run_kind"), "session-maint", "run_kind")
    ctx.check((rec.get("errors") or 0) >= 1, "memory-stats errors >= 1")
    ctx.eq(summary.get("status"), "errors", "summary status == errors")
    ctx.eq(summary.get("remasked_sessions"), 0, "remasked_sessions == 0")
    ctx.eq(ctx.env.es.indices[SI]["docs"][key]["redact_version"], "r0", "redact_version unchanged")
    ctx.eq(ctx.env.archive.objects, before, "objects restored")
    _assert_archive_readable(ctx, key)


@case("C-MAINT-1", "#38 case 2: failing 2nd object PUT restores 1st", "maint38",
      default=False, suite="maint")
def maint38_second_object_put_fails_restores_first(ctx):
    key, key_file, main_obj, blob_obj, orig_main, orig_blob = _seed_remask_session(ctx)
    before = dict(ctx.env.archive.objects)
    ctx.env.archive.mode["fail_calls"] = {"put": {2}}
    try:
        r, summary, rec = _run_maint(ctx, key_file)
    finally:
        ctx.env.es.mode.clear()
        ctx.env.archive.mode.clear()
    es_puts = ctx.env.es.taken(lambda q: q.method == "PUT" and f"/{SI}/_doc/{key}" in q.path)
    ctx.eq(len(es_puts), 0, "no session doc PUT after 2nd object PUT failed")
    _assert_rewrite_then_rollback(ctx, main_obj, orig_main, "case2 main")
    blob_puts = ctx.env.archive.taken(lambda o: o.op == "put" and o.name == blob_obj)
    ctx.check(len(blob_puts) >= 1 and blob_puts[0].status == 500, "2nd object rewrite PUT failed with 500")
    ctx.eq(r.returncode, 1, "exit 1 on 2nd object PUT fail")
    ctx.check((rec.get("errors") or 0) >= 1, "memory-stats errors >= 1")
    ctx.eq(summary.get("status"), "errors", "summary status == errors")
    ctx.eq(summary.get("remasked_sessions"), 0, "remasked_sessions == 0")
    ctx.eq(ctx.env.es.indices[SI]["docs"][key]["redact_version"], "r0", "redact_version unchanged")
    ctx.eq(ctx.env.archive.objects, before, "1st object restored")
    _assert_archive_readable(ctx, key)


@case("C-MAINT-1", "#38 case 3: session doc PUT 409 rolls back without error", "maint38",
      default=False, suite="maint")
def maint38_conflict_409_rolls_back_without_error(ctx):
    key, key_file, main_obj, blob_obj, orig_main, orig_blob = _seed_remask_session(ctx)
    before = dict(ctx.env.archive.objects)
    ctx.env.es.mode["fail_rule"] = (lambda rec: rec.method == "PUT" and f"/{SI}/_doc/{key}" in rec.path, 409)
    try:
        r, summary, rec = _run_maint(ctx, key_file)
    finally:
        ctx.env.es.mode.clear()
        ctx.env.archive.mode.clear()
    es_puts = ctx.env.es.taken(lambda q: q.method == "PUT" and f"/{SI}/_doc/{key}" in q.path)
    ctx.check(len(es_puts) >= 1, "session doc conditional PUT attempted (kills remask-never)")
    _assert_rewrite_then_rollback(ctx, main_obj, orig_main, "case3 main")
    _assert_rewrite_then_rollback(ctx, blob_obj, orig_blob, "case3 blob")
    ctx.eq(len(ctx.env.archive.taken(lambda o: o.op == "put")), 4, "total 4 S3 PUTs")
    ctx.eq(r.returncode, 0, "409 conflict is not an error")
    ctx.eq(rec.get("errors"), 0, "errors == 0")
    ctx.eq(summary.get("status"), "ok", "summary status == ok")
    ctx.eq(summary.get("remasked_sessions"), 0, "remasked_sessions == 0")
    ctx.eq(ctx.env.es.indices[SI]["docs"][key]["redact_version"], "r0", "redact_version unchanged")
    ctx.eq(ctx.env.archive.objects, before, "objects restored")
    _assert_archive_readable(ctx, key)


@case("C-MAINT-1", "#38 case 4: sha256 mismatch on 2nd object rolls back 1st without error", "maint38",
      default=False, suite="maint")
def maint38_tamper_after_rewrite_rolls_back(ctx):
    key, key_file, main_obj, blob_obj, orig_main, _ = _seed_remask_session(ctx)
    ctx.env.archive.put("s3", blob_obj, fa.frame(b'{"forged":true}\n'))
    before = dict(ctx.env.archive.objects)
    try:
        r, summary, rec = _run_maint(ctx, key_file)
    finally:
        ctx.env.es.mode.clear()
        ctx.env.archive.mode.clear()
    es_puts = ctx.env.es.taken(lambda q: q.method == "PUT" and f"/{SI}/_doc/{key}" in q.path)
    ctx.eq(len(es_puts), 0, "no session doc PUT on tamper abort")
    _assert_rewrite_then_rollback(ctx, main_obj, orig_main, "case4 main")
    blob_puts = ctx.env.archive.taken(lambda o: o.op == "put" and o.name == blob_obj)
    ctx.eq(len(blob_puts), 0, "forged 2nd object never rewritten")
    ctx.eq(r.returncode, 0, "tamper abort is not an error")
    ctx.eq(rec.get("errors"), 0, "errors == 0")
    ctx.eq(summary.get("status"), "ok", "summary status == ok")
    ctx.eq(summary.get("remasked_sessions"), 0, "remasked_sessions == 0")
    ctx.eq(ctx.env.es.indices[SI]["docs"][key]["redact_version"], "r0", "redact_version unchanged")
    ctx.eq(ctx.env.archive.objects, before, "1st object restored, forged blob untouched")
    _assert_archive_readable(ctx, key, expect_blob_status=409)


@case("C-MAINT-1", "#38 case 5: failed rollback attempts once per object and keeps error", "maint38",
      default=False, suite="maint")
def maint38_failed_rollback_keeps_original_error(ctx):
    key, key_file, main_obj, blob_obj, orig_main, orig_blob = _seed_remask_session(ctx)
    ctx.env.es.mode["fail_rule"] = (lambda rec: rec.method == "PUT" and f"/{SI}/_doc/{key}" in rec.path, 500)
    ctx.env.archive.mode["fail_calls"] = {"put": {3, 4, 5, 6}}
    try:
        r, summary, rec = _run_maint(ctx, key_file)
    finally:
        ctx.env.es.mode.clear()
        ctx.env.archive.mode.clear()
    es_puts = ctx.env.es.taken(lambda q: q.method == "PUT" and f"/{SI}/_doc/{key}" in q.path)
    ctx.check(len(es_puts) >= 1, "session doc conditional PUT attempted")
    ctx.eq(r.returncode, 1, "exit 1")
    ctx.eq(rec.get("errors"), 1, "errors == 1")
    ctx.eq(summary.get("status"), "errors", "summary status == errors")
    ctx.eq(summary.get("errors"), 1, "summary errors == 1")
    puts = ctx.env.archive.taken(lambda o: o.op == "put")
    ctx.eq(len(puts), 4, "2 rewrites + 2 single-shot rollbacks")
    ctx.eq([p.status for p in puts], [200, 200, 500, 500], "2 rewrite 200s + 2 rollback 500s")
    ctx.check(puts[0].body != orig_main and puts[1].body != orig_blob, "rewrites altered bytes")
    ctx.check(puts[2].body == orig_main and puts[3].body == orig_blob, "rollbacks attempted original bytes")
