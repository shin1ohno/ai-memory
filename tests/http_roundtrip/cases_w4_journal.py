"""W4/W5 Rust write-journal, fault injection, recovery-race & recovery-blob-retry suites.

Covers plan section 4.6 and 5.7:
  - --suite write-journal (Rust-only: requires SESSION_WRITE_JOURNAL)
  - --suite write-journal-fault (Rust-only: all 4 plan 4.6 fault scenarios)
  - --suite recovery-race (Python & Rust)
  - --suite recovery-blob-retry (Python & Rust)
"""

from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import threading
import time

import fake_archive as fa
import lib
from cases_ses import LINE, SID, ingest_body, ready, segment, sess
from common import machine, verified
from lib import case

SI = "memory-session"
MI = "memory-session-message"
SECRET = "sk-" + "ant-api03-" + "roundtripsecret1234567890"  # split: no source line holds a key-shaped literal
SK_RE = re.compile(r"sk_[a-z2-7]{32}")
VALID_OPS = {
    "ingest", "blob", "state", "mark_incomplete", "purge", "clear_purged",
    "expire", "sweep", "embed", "remask", "rollback", "discard",
}
FORWARD_OPS = VALID_OPS - {"rollback", "discard"}


def _is_session_es_write(rec) -> bool:
    """True when `rec` mutates memory-session or memory-session-message,
    including POST /_bulk, _update, _delete_by_query, _update_by_query, PUT and DELETE."""
    if rec.path == "/_bulk":
        body = rec.body.decode("utf-8", "replace")
        return SI in body or MI in body
    if not (SI in rec.path or MI in rec.path):
        return False
    if rec.method in ("PUT", "DELETE"):
        return True
    if rec.method == "POST":
        return not rec.path.endswith(("/_search", "/_count", "/_mget"))
    return False


def _es_write_keys(recs) -> set[str]:
    keys: set[str] = set()
    for r in recs:
        if not _is_session_es_write(r):
            continue
        keys.update(SK_RE.findall(r.path))
        keys.update(SK_RE.findall(r.body.decode("utf-8", "replace")))
    return keys


def _s3_write_keys(ops) -> set[str]:
    keys: set[str] = set()
    for o in ops:
        if o.op in ("put", "delete") and o.name:
            keys.update(SK_RE.findall(o.name))
    return keys


def _read_journal(path: str) -> list[dict]:
    if not os.path.exists(path) or os.path.realpath(path) == "/dev/full":
        return []
    rows = []
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.strip()
            if ln:
                rows.append(json.loads(ln))
    return rows


def _swap_to_dev_full(path: str) -> None:
    tmp = path + ".full.tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    os.symlink("/dev/full", tmp)
    os.replace(tmp, path)


def _run_maint(ctx, env_over: dict, timeout: int = 60):
    spec = ctx.env.maint_spec()
    mapping = {"repo": lib.REPO, "port": 0}
    env = ctx.env.mcp_env(**env_over)
    for k, v in spec.get("env", {}).items():
        env[k] = v.format(**mapping)
    env.setdefault("SESSION_MAINT_LOCK", os.path.join(ctx.env.log_dir, "journal-maint.lock"))
    argv = lib.expand(spec["argv"], mapping) + ["run"]
    return subprocess.run(argv, cwd=spec["cwd"].format(**mapping), env=env,
                          capture_output=True, text=True, timeout=timeout)


def _seed_r0_session(ctx, key: str, sid: str, *, tamper_blob: bool = False):
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
    secret_line = (LINE.replace("hello roundtrip", f"token {SECRET}").replace(SID, sid) + "\n").encode("utf-8")
    blob_bytes = f"tool output {SECRET}\n".encode("utf-8")
    main_obj = f"sessions/host-a/{key}/g0/000000000000.jsonl.zst"
    blob_obj = f"sessions/host-a/{key}/tool-results/t1.txt.zst"
    orig_main = fa.frame(secret_line)
    orig_blob = fa.frame(b'{"forged":true}\n' if tamper_blob else blob_bytes)
    ctx.env.archive.put("s3", main_obj, orig_main)
    ctx.env.archive.put("s3", blob_obj, orig_blob)
    ctx.env.es.seed(SI, key, {
        "session_key": key, "host": "host-a", "project": "-work-roundtrip",
        "session_id": sid, "title": f"remask {SECRET}",
        "started_at": now, "updated_at": now,
        "archived": True, "archive_complete": True, "generation": 0,
        "offset": len(secret_line), "archive_bytes": len(secret_line),
        "redact_version": "r0",
        "archive_chunks": [
            {"generation": 0, "offset": 0, "end_offset": len(secret_line),
             "bytes": len(secret_line), "archived": True,
             "sha256": hashlib.sha256(secret_line).hexdigest()},
            {"name": "t1.txt", "bytes": len(blob_bytes),
             "sha256": hashlib.sha256(blob_bytes).hexdigest()},
        ],
    })
    ctx.env.es.seed(MI, f"{key}:0", {
        "session_key": key, "host": "host-a", "msg_index": 0, "role": "user",
        "text": f"see {SECRET}", "redact_version": "r0", "embedding_status": "done",
    })
    return main_obj, blob_obj, orig_main, orig_blob


def _cleanup_session(base: str, key: str | None) -> None:
    if not key:
        return
    for path in (f"/session?session_key={key}", f"/purged?session_key={key}"):
        try:
            sess(base, "DELETE", path, verified())
        except Exception:  # noqa: BLE001
            pass


def _run_maint_holding_first_writes(ctx, env: dict, jpath: str, watch: dict) -> dict:
    """Run maint once; hold the first ES session write or S3 put/delete of each
    key in `watch` at the fake, and read the journal while that write is held.

    Returns {key: journal rows of that key at the moment its first write was
    held, None: the CompletedProcess}. A key whose write is never seen is absent.
    The next gate is armed before the held write is let through, so no first
    write can slip past between two holds."""
    pending = set(watch)

    def _es_key(rec):
        if not _is_session_es_write(rec):
            return None
        text = rec.path + rec.body.decode("utf-8", "replace")
        return next((k for k in watch if k in text), None)

    def _s3_key(op):
        if op.op not in ("put", "delete"):
            return None
        return next((k for k in watch if k in (op.name or "")), None)

    def es_pred(rec):
        return _es_key(rec) in pending

    def s3_pred(op):
        return _s3_key(op) in pending

    arm = {"es": lambda: ctx.env.es.hold(es_pred), "s3": lambda: ctx.env.archive.hold(None, pred=s3_pred)}
    key_of = {"es": _es_key, "s3": _s3_key}
    gates = {name: arm[name]() for name in arm}
    seen: dict = {}
    box: dict = {}
    t = threading.Thread(target=lambda: box.setdefault("r", _run_maint(ctx, env)))
    t.start()
    try:
        deadline = time.monotonic() + 90
        while t.is_alive() and time.monotonic() < deadline:
            for name in ("es", "s3"):
                gate = gates[name]
                if not gate["arrived"].is_set():
                    continue
                k = key_of[name](gate["held"])
                if k in pending:
                    seen[k] = [r for r in _read_journal(jpath) if r.get("session_key") == k]
                    pending.discard(k)
                gates[name] = arm[name]()
                gate["go"].set()
            time.sleep(0.005)
        t.join(timeout=60)
    finally:
        ctx.env.es.release()
        ctx.env.archive.release()
        for gate in gates.values():
            gate["go"].set()
    seen[None] = box.get("r")
    if seen[None] is None:
        raise lib.CaseFailure("maint did not finish while its first writes were being held")
    return seen


@case("WRITE-JOURNAL", "all 12 session/archive write ops journaled before first mutation",
      "journal", default=False, suite="write-journal")
def write_journal_coverage(ctx):
    ctx.env.es.reset_data()
    ctx.env.es.clear()
    ctx.env.es.mode.clear()
    ctx.env.archive.reset()
    for name in (SI, MI, "memory-stats"):
        ctx.env.es.indices[name] = {"def": None, "docs": {}, "seq": {}}
    jpath = os.path.join(ctx.env.log_dir, "session-writes.jsonl")
    key_file = os.path.join(ctx.env.log_dir, "journal-redact.key")
    with open(key_file, "w", encoding="utf-8") as fh:
        fh.write("hmac-key-for-tests\n")
    env = {**ctx.env.archive.env("s3"), "SESSION_WRITE_JOURNAL": jpath, "SESSION_REDACT_KEY_FILE": key_file}
    base = ctx.env.mcp("mcp-journal", **env)
    base2 = ctx.env.mcp("mcp-journal-2", **env)
    try:
        ctx.check(ready(base), "server 1 ready")
        ctx.check(ready(base2), "server 2 ready")
        ctx.env.es.clear()
        ctx.env.archive.ops.clear()

        # Server ops: ingest, blob, state, mark_incomplete, purge, clear_purged.
        st, j = sess(base, "POST", "/ingest", machine("session-search-a"), body=ingest_body())
        ctx.eq(st, 200, "ingest 200")
        k_main = j["session_key"]
        sb, _ = sess(base, "POST", "/blob", machine("session-search-a"), body={
            "session_key": k_main, "name": "t1.txt", "content": "blob-1\n",
            "sha256": hashlib.sha256(b"blob-1\n").hexdigest(),
        })
        ctx.eq(sb, 200, "blob 200")
        ss, _ = sess(base, "POST", "/state", machine("session-search-a"),
                     body={"session_key": k_main, "jsonl_exists": True})
        ctx.eq(ss, 200, "state 200")
        # Remove archived main chunk to trigger mark_incomplete on GET /archive.
        chunk_obj = f"sessions/host-a/{k_main}/g0/000000000000.jsonl.zst"
        ctx.env.archive.remove("s3", chunk_obj)
        si_st, si_j = sess(base, "GET", f"/archive?session_key={k_main}", verified())
        ctx.eq(si_st, 409, "GET /archive triggers 409 archive_incomplete")
        ctx.eq((si_j or {}).get("error"), "archive_incomplete", "error=archive_incomplete")
        sp, _ = sess(base, "DELETE", f"/session?session_key={k_main}", verified())
        ctx.eq(sp, 200, "purge 200")
        sc, _ = sess(base, "DELETE", f"/purged?session_key={k_main}", verified())
        ctx.eq(sc, 200, "clear_purged 200")

        # Server discard op: concurrent purge while segment 2 is held at /_bulk.
        sid_disc = SID.replace("0f0e", "0d0e")
        s1 = segment([LINE])
        s2 = segment([LINE.replace("hello roundtrip", "second seg")], offset=s1["end_offset"])
        sd0, jd0 = sess(base, "POST", "/ingest", machine("session-search-a"),
                        body=ingest_body(seg=s1, sid=sid_disc))
        ctx.eq(sd0, 200, "discard seed ingest 200")
        k_disc = jd0["session_key"]
        gate = ctx.env.es.hold(lambda rec: rec.path == "/_bulk" and k_disc in rec.body.decode("utf-8", "replace")
                               and '"index"' in rec.body.decode("utf-8", "replace").split("\n", 1)[0])
        res_box: dict = {}
        t_disc = threading.Thread(
            target=lambda: res_box.setdefault(
                "res", sess(base, "POST", "/ingest", machine("session-search-a"),
                            body=ingest_body(seg=s2, sid=sid_disc))))
        t_disc.start()
        try:
            ctx.check(gate["arrived"].wait(15), "discard writer reached /_bulk")
            dp, _ = sess(base2, "DELETE", f"/session?session_key={k_disc}", verified())
            ctx.eq(dp, 200, "competing purge 200")
            ctx.env.es.release()
            t_disc.join(timeout=20)
        finally:
            ctx.env.es.release()
        ctx.eq(res_box["res"][0], 409, "competing writer discarded with 409 purged")

        # Maint ops: expire, sweep, embed, remask, rollback.
        old_366 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 366 * 86400))
        old_31 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 31 * 86400))
        k_exp = "sk_expaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        k_swp = "sk_swpaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        k_emb = "sk_embaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        k_rem = "sk_remaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        k_rbk = "sk_rbkaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ctx.env.es.seed(SI, k_exp, {"session_key": k_exp, "host": "host-a", "updated_at": old_366})
        ctx.env.es.seed(SI, k_swp, {"session_key": k_swp, "host": "host-a", "purged_at": old_31,
                                    "purged_by": "retention"})
        ctx.env.es.seed(MI, f"{k_emb}:0", {"session_key": k_emb, "host": "host-a", "msg_index": 0,
                                           "role": "user", "text": "pending embed text",
                                           "redact_version": "r1", "embedding_status": "pending"})
        _seed_r0_session(ctx, k_rem, "21111111-2222-4333-8444-555555555555", tamper_blob=False)
        _seed_r0_session(ctx, k_rbk, "31111111-2222-4333-8444-555555555555", tamper_blob=True)

        # Ordering by observation: hold the first ES or S3 write of each
        # single-op session at the fake and read the journal while it is held.
        watch = {k_exp: "expire", k_swp: "sweep", k_rem: "remask"}
        at_first_write = _run_maint_holding_first_writes(ctx, env, jpath, watch)
        mr = at_first_write.pop(None)
        ctx.eq(mr.returncode, 0, f"maint run exit 0: {mr.stderr[-400:]}")

        rows = _read_journal(jpath)
        ctx.check(len(rows) >= 12, f"journal has >= 12 entries: {len(rows)}")
        for row in rows:
            ctx.eq(set(row), {"ts", "proc", "op", "session_key"}, f"exact 4 journal keys: {row}")
            ctx.check(row["proc"] in ("server", "maint"), f"proc valid: {row}")
            ctx.check(row["op"] in VALID_OPS, f"op valid: {row}")

        recorded_ops = {r["op"] for r in rows}
        ctx.eq(recorded_ops, VALID_OPS, f"all 12 ops recorded (missing: {VALID_OPS - recorded_ops})")

        # Every session mutated in ES or S3 must appear in the journal (0 unjournaled writes).
        mutated_keys = _es_write_keys(ctx.env.es.taken()) | _s3_write_keys(ctx.env.archive.taken())
        journal_keys = {r["session_key"] for r in rows}
        ctx.check(mutated_keys <= journal_keys,
                  f"0 unjournaled session mutations (missing: {mutated_keys - journal_keys})")

        # For each single-op maint session, verify only 1 forward journal line and ts <= first write.
        for k_single, want_op in ((k_exp, "expire"), (k_swp, "sweep"), (k_rem, "remask")):
            fwd = [r for r in rows if r["session_key"] == k_single and r["op"] in FORWARD_OPS]
            ctx.eq([r["op"] for r in fwd], [want_op], f"{k_single}: exactly 1 forward journal line ({want_op})")
            ctx.check(k_single in at_first_write, f"{k_single}: first ES/S3 write observed and held")
            held_ops = [r["op"] for r in at_first_write[k_single] if r["op"] in FORWARD_OPS]
            ctx.eq(held_ops, [want_op],
                   f"{k_single}: forward journal line already on disk while its first write was held")
    finally:
        ctx.env.es.release()
        ctx.env.archive.release()
        ctx.env.stop("mcp-journal")
        ctx.env.stop("mcp-journal-2")


@case("WRITE-JOURNAL-FAULT", "plan 4.6(1): pre-write journal failure blocks server & maint writes (0 ES/S3)",
      "journal-fault", default=False, suite="write-journal-fault")
def write_journal_fault_pre_write(ctx):
    ctx.env.es.reset_data()
    ctx.env.es.clear()
    ctx.env.es.mode.clear()
    ctx.env.archive.reset()
    for name in (SI, MI, "memory-stats"):
        ctx.env.es.indices[name] = {"def": None, "docs": {}, "seq": {}}
    jpath = os.path.join(ctx.env.log_dir, "fault-pre.jsonl")
    _swap_to_dev_full(jpath)
    key_file = os.path.join(ctx.env.log_dir, "fault-pre.key")
    with open(key_file, "w", encoding="utf-8") as fh:
        fh.write("hmac-key-for-tests\n")
    env = {**ctx.env.archive.env("s3"), "SESSION_WRITE_JOURNAL": jpath, "SESSION_REDACT_KEY_FILE": key_file}
    base = ctx.env.mcp("mcp-journal-fault-pre", **env)
    try:
        ctx.check(ready(base), "server ready")
        ctx.env.es.clear()
        ctx.env.archive.ops.clear()
        st, _ = sess(base, "POST", "/ingest", machine("session-search-a"), body=ingest_body())
        ctx.eq(st, 503, "server returns 503 when journal append fails")
        es_writes = ctx.env.es.taken(_is_session_es_write)
        s3_writes = ctx.env.archive.taken(lambda o: o.op in ("put", "delete"))
        ctx.eq(len(es_writes), 0, f"0 ES session/bulk mutations on server pre-write fault: {[w.path for w in es_writes]}")
        ctx.eq(len(s3_writes), 0, "0 S3 mutations on server pre-write fault")

        old_ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 366 * 86400))
        ctx.env.es.seed(SI, "sk_oldfaultaaaaaaaaaaaaaaaaaaaaaaaa", {
            "session_key": "sk_oldfaultaaaaaaaaaaaaaaaaaaaaaaaa", "host": "host-a", "updated_at": old_ts,
        })
        _seed_r0_session(ctx, "sk_remfaultaaaaaaaaaaaaaaaaaaaaaaaa", "41111111-2222-4333-8444-555555555555")
        ctx.env.es.clear()
        ctx.env.archive.ops.clear()
        mr = _run_maint(ctx, env)
        ctx.eq(mr.returncode, 1, "maint exits 1 on journal write failure")
        maint_es_writes = ctx.env.es.taken(_is_session_es_write)
        maint_s3_writes = ctx.env.archive.taken(lambda o: o.op in ("put", "delete"))
        ctx.eq(len(maint_es_writes), 0,
               f"0 ES session/bulk mutations on maint pre-write fault: {[w.path for w in maint_es_writes]}")
        ctx.eq(len(maint_s3_writes), 0, "0 S3 mutations on maint pre-write fault")
    finally:
        ctx.env.stop("mcp-journal-fault-pre")


@case("WRITE-JOURNAL-FAULT", "plan 4.6(2): remask 409 rollback succeeds even when journal fails",
      "journal-fault", default=False, suite="write-journal-fault")
def write_journal_fault_remask_rollback(ctx):
    ctx.env.es.reset_data()
    ctx.env.es.clear()
    ctx.env.es.mode.clear()
    ctx.env.archive.reset()
    for name in (SI, MI, "memory-stats"):
        ctx.env.es.indices[name] = {"def": None, "docs": {}, "seq": {}}
    jpath = os.path.join(ctx.env.log_dir, "fault-remask-rb.jsonl")
    key_file = os.path.join(ctx.env.log_dir, "fault-remask-rb.key")
    with open(key_file, "w", encoding="utf-8") as fh:
        fh.write("hmac-key-for-tests\n")

    k = "sk_rbkfaultaaaaaaaaaaaaaaaaaaaaaaaa"
    _seed_r0_session(ctx, k, "51111111-2222-4333-8444-555555555555")
    before = dict(ctx.env.archive.objects)
    env = {**ctx.env.archive.env("s3"), "SESSION_WRITE_JOURNAL": jpath, "SESSION_REDACT_KEY_FILE": key_file}

    hold = ctx.env.es.hold(lambda rec: rec.method == "PUT" and f"/{SI}/_doc/{k}" in rec.path)
    out_box: dict = {}
    t = threading.Thread(target=lambda: out_box.setdefault("r", _run_maint(ctx, env)))
    t.start()
    try:
        ctx.check(hold["arrived"].wait(15), "remask conditional ES PUT held")
        _swap_to_dev_full(jpath)
        ctx.env.es.mode["fail_rule"] = (lambda rec: rec.method == "PUT" and f"/{SI}/_doc/{k}" in rec.path, 409)
        ctx.env.es.release()
        t.join(timeout=30)
    finally:
        ctx.env.es.mode.clear()
        ctx.env.es.release()

    ctx.eq(out_box["r"].returncode, 0, "remask 409 rollback exits 0 even with faulted journal")
    puts = ctx.env.archive.taken(lambda o: o.op == "put" and k in (o.name or ""))
    ctx.eq(len(puts), 4, f"2 rewrites + 2 rollbacks despite faulted journal (got {len(puts)})")
    ctx.eq(ctx.env.archive.objects, before, "original bytes restored despite faulted journal")

    # Verify /archive and /archive/tool-results are readable (not 409 archive_tampered).
    v_base = ctx.env.mcp("mcp-verify-rb-fault", **ctx.env.archive.env("s3"))
    try:
        ctx.check(ready(v_base), "verify server ready")
        ga = lib.request("GET", f"{v_base}/memory/sessions/v1/archive?session_key={k}", headers=verified())
        ctx.eq(ga.status, 200, "GET /archive 200 (not archive_tampered)")
        gt = lib.request("GET", f"{v_base}/memory/sessions/v1/archive/tool-results?session_key={k}",
                         headers=verified())
        ctx.eq(gt.status, 200, "GET /archive/tool-results 200 (not archive_tampered)")
    finally:
        ctx.env.stop("mcp-verify-rb-fault")


@case("WRITE-JOURNAL-FAULT", "plan 4.6(3): best-effort discard on faulted journal during post-PUT purge check",
      "journal-fault", default=False, suite="write-journal-fault")
def write_journal_fault_discard(ctx):
    ctx.env.es.reset_data()
    ctx.env.es.clear()
    ctx.env.es.mode.clear()
    ctx.env.archive.reset()
    for name in (SI, MI, "memory-stats"):
        ctx.env.es.indices[name] = {"def": None, "docs": {}, "seq": {}}
    jpath = os.path.join(ctx.env.log_dir, "fault-discard.jsonl")
    env = {**ctx.env.archive.env("s3"), "SESSION_WRITE_JOURNAL": jpath}
    base = ctx.env.mcp("mcp-journal-discard", **env)
    try:
        ctx.check(ready(base), "server ready")
        # Learn real session_key via seed+purge+clear.
        st0, j0 = sess(base, "POST", "/ingest", machine("session-search-a"), body=ingest_body())
        ctx.eq(st0, 200, "seed ingest")
        key = j0["session_key"]
        sess(base, "DELETE", f"/session?session_key={key}", verified())
        sess(base, "DELETE", f"/purged?session_key={key}", verified())
        ctx.env.archive.ops.clear()

        # Hold the POST-PUT purge check (sessions_app.py:466 / app.rs:1345): the GET
        # that runs AFTER the S3 PUT has already landed.
        hold = ctx.env.es.hold(
            lambda rec: rec.method == "GET"
            and f"/{SI}/_doc/{key}" in rec.path
            and bool(ctx.env.archive.taken(lambda o: o.op == "put" and key in (o.name or "")))
        )
        res_box: dict = {}
        t = threading.Thread(
            target=lambda: res_box.setdefault(
                "res", sess(base, "POST", "/ingest", machine("session-search-a"), body=ingest_body())))
        t.start()
        try:
            ctx.check(hold["arrived"].wait(15), "post-PUT ES purge-check GET held")
            _swap_to_dev_full(jpath)
            ctx.env.es.seed(SI, key, {"session_key": key, "host": "host-a",
                                      "purged_at": "2026-11-01T00:00:00Z", "purged_by": "test"})
            ctx.env.es.release()
            t.join(timeout=20)
        finally:
            ctx.env.es.release()

        ctx.eq(res_box["res"][0], 409, "server returns 409 purged")
        ctx.eq((res_box["res"][1] or {}).get("error"), "purged", "error=purged")
        s3_puts = ctx.env.archive.taken(lambda o: o.op == "put" and key in (o.name or ""))
        s3_dels = ctx.env.archive.taken(lambda o: o.op == "delete" and key in (o.name or ""))
        ctx.check(len(s3_puts) >= 1 and len(s3_dels) >= 1,
                  f"S3 PUT then discard DELETE exercised (puts={len(s3_puts)} dels={len(s3_dels)})")
        ctx.eq(ctx.env.archive.names("s3", f"sessions/host-a/{key}/"), [],
               "discarded objects leave 0 in S3 purged prefix")
    finally:
        ctx.env.es.release()
        ctx.env.stop("mcp-journal-discard")


@case("WRITE-JOURNAL-FAULT", "plan 4.6(4): mid-remask journal fault completes 1st session & skips 2nd",
      "journal-fault", default=False, suite="write-journal-fault")
def write_journal_fault_mid_remask(ctx):
    ctx.env.es.reset_data()
    ctx.env.es.clear()
    ctx.env.es.mode.clear()
    ctx.env.archive.reset()
    for name in (SI, MI, "memory-stats"):
        ctx.env.es.indices[name] = {"def": None, "docs": {}, "seq": {}}
    jpath = os.path.join(ctx.env.log_dir, "fault-mid.jsonl")
    key_file = os.path.join(ctx.env.log_dir, "redact-mid.key")
    with open(key_file, "w", encoding="utf-8") as fh:
        fh.write("hmac-key-for-tests\n")

    k1 = "sk_midaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    k2 = "sk_midbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    _seed_r0_session(ctx, k1, "11111111-2222-4333-8444-555555555555")
    _seed_r0_session(ctx, k2, "21111111-2222-4333-8444-555555555555")
    ctx.env.es.clear()
    ctx.env.archive.ops.clear()

    hold = ctx.env.archive.hold("put", k1)
    env = {**ctx.env.archive.env("s3"), "SESSION_WRITE_JOURNAL": jpath, "SESSION_REDACT_KEY_FILE": key_file}
    jpath_before = jpath + ".before"
    out_box: dict = {}
    t = threading.Thread(target=lambda: out_box.setdefault("r", _run_maint(ctx, env)))
    t.start()
    try:
        ctx.check(hold["arrived"].wait(15), "1st session S3 PUT held")
        if os.path.exists(jpath) and os.path.realpath(jpath) != "/dev/full":
            os.link(jpath, jpath_before)
        _swap_to_dev_full(jpath)
        ctx.env.archive.release()
        t.join(timeout=30)
    finally:
        ctx.env.archive.release()

    ctx.eq(out_box["r"].returncode, 1, "maint exits 1 after 2nd session journal failure")
    # 1st session completed cleanly with exactly 1 journal line and updated doc (not archive_tampered).
    rows = _read_journal(jpath_before)
    k1_rows = [r for r in rows if r.get("session_key") == k1]
    ctx.eq(len(k1_rows), 1, f"1st session has exactly 1 journal row before writes: {k1_rows}")
    ctx.eq(k1_rows[0].get("op"), "remask", "1st session journal op == remask")
    ctx.eq(ctx.env.es.indices[SI]["docs"][k1]["redact_version"], "r1", "1st session updated to r1")
    # 2nd session untouched: 0 ES mutations and 0 S3 writes.
    ctx.eq(ctx.env.es.indices[SI]["docs"][k2]["redact_version"], "r0", "2nd session untouched")
    k2_es_writes = [w for w in ctx.env.es.taken(_is_session_es_write)
                    if k2 in w.path or k2 in w.body.decode("utf-8", "replace")]
    k2_s3_writes = ctx.env.archive.taken(lambda o: o.op in ("put", "delete") and k2 in (o.name or ""))
    ctx.eq(len(k2_es_writes), 0, f"0 ES writes for 2nd session: {[w.path for w in k2_es_writes]}")
    ctx.eq(len(k2_s3_writes), 0, "0 S3 writes for 2nd session")

    # Verify 1st session /archive and /archive/tool-results are readable (200, not archive_tampered).
    v_base = ctx.env.mcp("mcp-verify-mid", **ctx.env.archive.env("s3"))
    try:
        ctx.check(ready(v_base), "verify server ready")
        ga = lib.request("GET", f"{v_base}/memory/sessions/v1/archive?session_key={k1}", headers=verified())
        ctx.eq(ga.status, 200, "1st session GET /archive 200 (not archive_tampered)")
        gt = lib.request("GET", f"{v_base}/memory/sessions/v1/archive/tool-results?session_key={k1}",
                         headers=verified())
        ctx.eq(gt.status, 200, "1st session GET /archive/tool-results 200 (not archive_tampered)")
    finally:
        ctx.env.stop("mcp-verify-mid")


@case("RECOVERY-RACE", "remask 409 race, hold lock, slow S3 flock wait, and external lock holder",
      "recovery-race", default=False, suite="recovery-race")
def recovery_race_suite(ctx):
    """Plan 5.7 recovery-race (1)-(4).

    Known race, parity only: the remask rollback overwrites a re-ingested object
    with the old bytes in both implementations; a later fix that makes rollback
    conditional must update this case."""
    ctx.env.es.reset_data()
    ctx.env.es.clear()
    ctx.env.es.mode.clear()
    ctx.env.archive.reset()
    for name in (SI, MI, "memory-stats"):
        ctx.env.es.indices[name] = {"def": None, "docs": {}, "seq": {}}
    lock_path = os.path.join(ctx.env.log_dir, "race.lock")
    key_file = os.path.join(ctx.env.log_dir, "race-redact.key")
    with open(key_file, "w", encoding="utf-8") as fh:
        fh.write("hmac-key-for-tests\n")
    env = {**ctx.env.archive.env("s3"), "SESSION_MAINT_LOCK": lock_path, "SESSION_REDACT_KEY_FILE": key_file}

    # (1) Remask 409 race positive control (plan 5.7):
    #     seed r0 session (chunk + blob), hold maint's conditional ES PUT,
    #     run DELETE /session + DELETE /purged + re-ingest + re-blob with different data,
    #     then release PUT (409) -> rollback PUTs land AFTER re-ingest/re-blob -> 409 archive_tampered.
    base = ctx.env.mcp("mcp-race", **ctx.env.archive.env("s3"))
    key = None
    try:
        ctx.check(ready(base), "race server ready")
        st0, j0 = sess(base, "POST", "/ingest", machine("session-search-a"), body=ingest_body())
        ctx.eq(st0, 200, "race key discovery ingest 200")
        key = j0["session_key"]
        sess(base, "DELETE", f"/session?session_key={key}", verified())
        sess(base, "DELETE", f"/purged?session_key={key}", verified())

        _seed_r0_session(ctx, key, SID)

        hold_put = ctx.env.es.hold(lambda rec: rec.method == "PUT" and f"/{SI}/_doc/{key}" in rec.path)
        race_box: dict = {}
        t_race = threading.Thread(target=lambda: race_box.setdefault("r", _run_maint(ctx, env)))
        t_race.start()
        try:
            ctx.check(hold_put["arrived"].wait(15), "maint conditional ES PUT held")
            sd, _ = sess(base, "DELETE", f"/session?session_key={key}", verified())
            ctx.eq(sd, 200, "race DELETE /session 200")
            sp, _ = sess(base, "DELETE", f"/purged?session_key={key}", verified())
            ctx.eq(sp, 200, "race DELETE /purged 200")
            sr, _ = sess(base, "POST", "/ingest", machine("session-search-a"), body=ingest_body())
            ctx.eq(sr, 200, "race re-ingest 200")
            new_blob = b"clean re-sent tool output\n"
            sb, _ = sess(base, "POST", "/blob", machine("session-search-a"), body={
                "session_key": key, "name": "t1.txt",
                "content": new_blob.decode("utf-8"),
                "sha256": hashlib.sha256(new_blob).hexdigest(),
            })
            ctx.eq(sb, 200, "race re-blob 200")
            # Count PUTs AFTER re-ingest/re-blob and BEFORE releasing ES hold so
            # we only count remask's post-purge rollback PUTs, not the re-ingest PUT.
            puts_before_release = len(ctx.env.archive.taken(lambda o: o.op == "put" and key in (o.name or "")))
            ctx.env.es.release()
            t_race.join(timeout=30)
        finally:
            ctx.env.es.release()
        ctx.eq(race_box["r"].returncode, 0, "remask 409 conflict exits 0")
        puts_after_release = ctx.env.archive.taken(lambda o: o.op == "put" and key in (o.name or ""))
        ctx.check(len(puts_after_release) > puts_before_release,
                  f"rollback PUT landed after purge+re-ingest (before={puts_before_release} after={len(puts_after_release)})")
        ga, gaj = sess(base, "GET", f"/archive?session_key={key}", verified())
        ctx.eq(ga, 409, "re-ingested /archive detects 409 archive_tampered positive control")
        ctx.eq((gaj or {}).get("error"), "archive_tampered", "/archive error=archive_tampered")
        gt, gtj = sess(base, "GET", f"/archive/tool-results?session_key={key}", verified())
        ctx.eq(gt, 409, "re-ingested /archive/tool-results detects 409 archive_tampered positive control")
        ctx.eq((gtj or {}).get("error"), "archive_tampered", "/archive/tool-results error=archive_tampered")
    finally:
        _cleanup_session(base, key)
        ctx.env.stop("mcp-race")

    # (2) Hold lock -> maint exits 0 with 0 ES/S3 calls.
    with open(lock_path, "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ctx.env.es.clear()
        ctx.env.archive.ops.clear()
        r_hold = _run_maint(ctx, env)
        ctx.eq(r_hold.returncode, 0, "held lock -> exit 0")
        ctx.eq(len(ctx.env.es.taken()), 0, "held lock -> 0 ES calls")
        ctx.eq(len(ctx.env.archive.taken()), 0, "held lock -> 0 S3 calls")

    # (3) Slow S3 while maint runs -> blocking flock waits until maint finishes,
    #     and post-lock purge + re-ingest leaves 0 stale objects and readable archives;
    # (4) non-blocking flock fails while maint holds lock.
    ctx.env.es.reset_data()
    ctx.env.archive.reset()
    for name in (SI, MI, "memory-stats"):
        ctx.env.es.indices[name] = {"def": None, "docs": {}, "seq": {}}
    old_ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 366 * 86400))
    sk_slow = "sk_slowaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    obj_slow = f"sessions/host-a/{sk_slow}/g0/000000000000.jsonl.zst"
    ctx.env.archive.put("s3", obj_slow, fa.frame(LINE.encode("utf-8")))
    ctx.env.es.seed(SI, sk_slow, {"session_key": sk_slow, "host": "host-a", "updated_at": old_ts,
                                  "archive_chunks": [{"generation": 0, "offset": 0, "archived": True}]})
    hold_del = ctx.env.archive.hold("delete", sk_slow)
    box: dict = {}
    wait_done = threading.Event()
    t = threading.Thread(target=lambda: box.setdefault("r", _run_maint(ctx, env)))
    t.start()
    try:
        ctx.check(hold_del["arrived"].wait(15), "maint holds lock during slow S3")
        with open(lock_path, "a") as probe:
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                ctx.check(False, "expected flock LOCK_NB to fail while maint runs")
            except BlockingIOError:
                ctx.check(True, "flock LOCK_NB fails while maint runs")

        def _waiter():
            with open(lock_path, "a") as wf:
                fcntl.flock(wf, fcntl.LOCK_EX)
                wait_done.set()

        wt = threading.Thread(target=_waiter)
        wt.start()
        time.sleep(0.2)
        ctx.check(not wait_done.is_set(), "blocking flock waits while maint holds lock")
        ctx.env.archive.release()
        t.join(timeout=30)
        ctx.check(wait_done.wait(10), "blocking flock acquires lock after maint exits")
        wt.join(timeout=5)
    finally:
        ctx.env.archive.release()
    ctx.eq(box["r"].returncode, 0, "slow S3 maint finishes cleanly")

    # Post-lock purge + re-ingest verifies clean archive & tool-results (plan 5.7(3)).
    base_clean = ctx.env.mcp("mcp-race-clean", **ctx.env.archive.env("s3"))
    clean_key = None
    try:
        ctx.check(ready(base_clean), "clean server ready")
        sid_clean = SID.replace("0f0e", "0c1e")
        sc0, jc0 = sess(base_clean, "POST", "/ingest", machine("session-search-a"),
                        body=ingest_body(sid=sid_clean))
        ctx.eq(sc0, 200, "post-lock initial ingest")
        clean_key = jc0["session_key"]
        ctx.eq(sess(base_clean, "DELETE", f"/session?session_key={clean_key}", verified())[0], 200,
               "post-lock purge")
        ctx.eq(ctx.env.archive.names("s3", f"sessions/host-a/{clean_key}/"), [],
               "0 objects left in purged prefix")
        ctx.eq(sess(base_clean, "DELETE", f"/purged?session_key={clean_key}", verified())[0], 200,
               "post-lock clear_purged")
        ctx.eq(sess(base_clean, "POST", "/ingest", machine("session-search-a"),
                    body=ingest_body(sid=sid_clean))[0], 200, "post-lock re-ingest")
        b_bytes = b"post-lock clean blob\n"
        b_sha = hashlib.sha256(b_bytes).hexdigest()
        ctx.eq(sess(base_clean, "POST", "/blob", machine("session-search-a"), body={
            "session_key": clean_key, "name": "ok.txt",
            "content": b_bytes.decode("utf-8"), "sha256": b_sha,
        })[0], 200, "post-lock re-blob")
        ga2 = lib.request("GET", f"{base_clean}/memory/sessions/v1/archive?session_key={clean_key}",
                          headers=verified())
        ctx.eq(ga2.status, 200, "post-lock /archive 200")
        ctx.check(b"hello roundtrip" in ga2.body, "post-lock /archive matches sent content")
        gt2 = lib.request("GET", f"{base_clean}/memory/sessions/v1/archive/tool-results?session_key={clean_key}",
                          headers=verified())
        ctx.eq(gt2.status, 200, "post-lock /archive/tool-results 200")
        with tarfile.open(fileobj=io.BytesIO(gt2.body), mode="r:") as tar:
            ctx.eq(hashlib.sha256(tar.extractfile("ok.txt").read()).hexdigest(), b_sha,
                   "post-lock blob sha256 matches")
    finally:
        _cleanup_session(base_clean, clean_key)
        ctx.env.stop("mcp-race-clean")


@case("RECOVERY-BLOB-RETRY", "side-file PUT failure returns 503 and retry succeeds cleanly",
      "recovery-blob", default=False, suite="recovery-blob-retry")
def recovery_blob_retry_suite(ctx):
    ctx.env.es.reset_data()
    ctx.env.archive.reset()
    for name in (SI, MI, "memory-stats"):
        ctx.env.es.indices[name] = {"def": None, "docs": {}, "seq": {}}
    env = ctx.env.archive.env("s3")
    base = ctx.env.mcp("mcp-blob-retry", **env)
    key = None
    try:
        ctx.check(ready(base), "server ready")
        st, j = sess(base, "POST", "/ingest", machine("session-search-a"), body=ingest_body())
        ctx.eq(st, 200, "ingest 200")
        key = j["session_key"]

        blob_bytes = b"retry tool result payload\n"
        blob_sha = hashlib.sha256(blob_bytes).hexdigest()
        ctx.env.archive.mode["fail_match"] = ("put", "tool-results", 500)
        ctx.env.archive.mode["fail_match_once"] = True
        st1, j1 = sess(base, "POST", "/blob", machine("session-search-a"), body={
            "session_key": key, "name": "retry.txt",
            "content": blob_bytes.decode("utf-8"), "sha256": blob_sha,
        })
        ctx.eq(st1, 503, "first /blob fails with 503 archive_unavailable")
        ctx.eq((j1 or {}).get("error"), "archive_unavailable", "503 error code")

        tr_before = lib.request("GET", f"{base}/memory/sessions/v1/archive/tool-results?session_key={key}",
                                headers=verified())
        ctx.eq(tr_before.status, 200, "GET /archive/tool-results returns 200 (empty tar) before retry")
        with tarfile.open(fileobj=io.BytesIO(tr_before.body), mode="r:") as tar:
            ctx.check("retry.txt" not in tar.getnames(), "failed blob absent from tar before retry")

        st2, _ = sess(base, "POST", "/blob", machine("session-search-a"), body={
            "session_key": key, "name": "retry.txt",
            "content": blob_bytes.decode("utf-8"), "sha256": blob_sha,
        })
        ctx.eq(st2, 200, "retry /blob returns 200")
        tr_after = lib.request("GET", f"{base}/memory/sessions/v1/archive/tool-results?session_key={key}",
                               headers=verified())
        ctx.eq(tr_after.status, 200, "GET /archive/tool-results 200 after retry")
        with tarfile.open(fileobj=io.BytesIO(tr_after.body), mode="r:") as tar:
            names = tar.getnames()
            ctx.eq(names, ["retry.txt"], f"retry.txt is exact tar member: {names}")
            got_bytes = tar.extractfile("retry.txt").read()
            ctx.eq(hashlib.sha256(got_bytes).hexdigest(), blob_sha, "retry.txt sha256 matches")
    finally:
        ctx.env.archive.mode.clear()
        _cleanup_session(base, key)
        ctx.env.stop("mcp-blob-retry")
