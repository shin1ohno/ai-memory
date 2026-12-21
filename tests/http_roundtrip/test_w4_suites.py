#!/usr/bin/env python3
"""Unit, local-fake, and shim E2E tests for Milestone B (S-HARNESS-W4) additions.

Tests:
  - profiles/rust.json (mcp, proxy, maint)
  - --suite filtering for all W4/W5 suites (including all 4 write-journal-fault scenarios)
  - FakeClaude, FakeES (fail_rule + _seq_no range/sort), FakeArchive (frame_header + wall_ts)
  - _is_session_es_write bulk/update/delete_by_query coverage
  - maint-record via run.py against local FakeES + Python sessions_maint.py (pass + negative controls)
  - read-shadow, write-journal, write-journal-fault via run.py against thin test-only shims
    wrapping the real Python memory-mcp server/maint (positive pass + negative controls);
    these are labelled "harness self-test (shim)": they prove the harness, not Rust
  - correction-1 F1-F12: each fix has a check here that fails against df684b3

Never touches any live service or live token.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import cases_w4_claude as w4c  # noqa: E402
import cases_w4_journal as w4j  # noqa: E402
import cases_w5_cutover as w5c  # noqa: E402
import fake_archive as fa  # noqa: E402
import lib  # noqa: E402
import run as rt_run  # noqa: E402
from fakes import FakeClaude, FakeES, Recorded  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(cond), detail))
    status = "PASS" if cond else "FAIL"
    suffix = f" ({detail})" if detail and not cond else ""
    print(f"{status}  {name}{suffix}", flush=True)


def _venv_python() -> str:
    cand = os.path.join(REPO, ".venv", "bin", "python")
    return cand if os.path.exists(cand) else sys.executable


def test_rust_profile_all_roles() -> None:
    with open(os.path.join(HERE, "profiles", "rust.json"), encoding="utf-8") as fh:
        prof = json.load(fh)
    check("rust_profile: has mcp, proxy, maint", {"mcp", "proxy", "maint"} <= set(prof))
    check(
        "rust_profile: mcp targets ai-memory-server",
        prof["mcp"]["argv"] == ["{repo}/rust/target/debug/ai-memory-server"]
        and prof["mcp"]["env"].get("PORT") == "{port}",
    )
    check(
        "rust_profile: maint targets ai-memory-session-maint",
        prof["maint"]["argv"] == ["{repo}/rust/target/debug/ai-memory-session-maint"],
    )


def test_w4_w5_suite_filtering() -> None:
    cases = rt_run.load_cases()
    defaults = rt_run.filter_cases(cases)
    check(
        "filter: default excludes all W4/W5 non-default suites",
        all(c.get("default", True) for c in defaults),
    )
    expected_counts = {
        "claude-enrich": 3,
        "write-journal": 1,
        "write-journal-fault": 4,
        "recovery-race": 1,
        "recovery-blob-retry": 1,
        "read-shadow": 1,
        "write-canary": 1,
        "recovery-canary": 1,
        "maint-record": 1,
        "archive-bidirectional": 1,
        "maint": 6,  # 1 C-MAINT-1 default + 5 #38 RemaskRollback cases
    }
    for suite, want in expected_counts.items():
        got = rt_run.filter_cases(cases, suite=suite)
        check(f"filter: --suite {suite} count == {want}", len(got) == want, f"got {len(got)}")


def test_fake_claude() -> None:
    fc = FakeClaude()
    try:
        r_rerank = lib.request(
            "POST",
            f"{fc.url}/v1/messages",
            headers={"Content-Type": "application/json"},
            body={"model": "claude-haiku-5-5", "messages": [{"role": "user", "content": json.dumps({
                "query": "q", "candidates": [{"index": 0, "content": "a"}, {"index": 1, "content": "b"}],
            })}]},
        )
        check("fake_claude: rerank 200", r_rerank.status == 200)
        ans = json.loads(r_rerank.json()["content"][0]["text"])
        check("fake_claude: rerank returns reversed order", ans == {"order": [1, 0]}, repr(ans))

        r_enrich = lib.request(
            "POST",
            f"{fc.url}/v1/messages",
            headers={"Content-Type": "application/json"},
            body={"model": "claude-haiku-5-5", "messages": [{"role": "user", "content": json.dumps({
                "content": "hello",
            })}]},
        )
        check("fake_claude: enrich 200", r_enrich.status == 200)
        eans = json.loads(r_enrich.json()["content"][0]["text"])
        check("fake_claude: enrich has tags/summary/context_header",
              {"tags", "summary", "context_header"} <= set(eans))

        fc.mode["status"] = 500
        r_err = lib.request("POST", f"{fc.url}/v1/messages", body={"messages": []})
        check("fake_claude: mode status 500", r_err.status == 500)
    finally:
        fc.close()


def test_fake_es_fail_rule_and_seq_no() -> None:
    es = FakeES()
    try:
        es.mode["fail_rule"] = (lambda rec: rec.method == "PUT" and "failme" in rec.path, 409)
        r1 = lib.request("PUT", f"{es.url}/memory-session/_doc/failme", body={"a": 1})
        r2 = lib.request("PUT", f"{es.url}/memory-session/_doc/ok1", body={"a": 1})
        r3 = lib.request("PUT", f"{es.url}/memory-session/_doc/ok2", body={"a": 2})
        check("fake_es: fail_rule returns 409 on matching PUT", r1.status == 409)
        check("fake_es: non-matching PUT still 201", r2.status in (200, 201) and r3.status in (200, 201))

        es.mode.clear()
        rsort = lib.request("POST", f"{es.url}/memory-session/_search", body={
            "size": 1, "seq_no_primary_term": True,
            "sort": [{"_seq_no": {"order": "desc"}}], "query": {"match_all": {}},
        })
        top = rsort.json()["hits"]["hits"][0]
        check("fake_es: sort _seq_no desc returns latest doc", top["_id"] == "ok2", repr(top))
        seq_ok1 = es.indices["memory-session"]["seq"]["ok1"][0]
        rrange = lib.request("POST", f"{es.url}/memory-session/_search", body={
            "size": 10, "seq_no_primary_term": True,
            "query": {"range": {"_seq_no": {"gt": seq_ok1}}},
        })
        ids = [h["_id"] for h in rrange.json()["hits"]["hits"]]
        check("fake_es: range _seq_no gt returns only newer docs", ids == ["ok2"], repr(ids))
    finally:
        es.close()


def test_es_write_counter_counts_bulk_and_updates() -> None:
    bulk_msg = Recorded("POST", "/_bulk", [], b'{"index":{"_index":"memory-session-message","_id":"1"}}\n{"x":1}\n')
    bulk_fact = Recorded("POST", "/_bulk", [], b'{"index":{"_index":"memory-fact","_id":"1"}}\n{"x":1}\n')
    upd_ses = Recorded("POST", "/memory-session/_update/sk_a", [], b'{"doc":{"jsonl_exists":true}}')
    del_q = Recorded("POST", "/memory-session-message/_delete_by_query", [], b'{"query":{"match_all":{}}}')
    search_ses = Recorded("POST", "/memory-session/_search", [], b'{"query":{"match_all":{}}}')
    stats_doc = Recorded("POST", "/memory-stats/_doc", [], b'{"run_kind":"session-maint"}')
    check("es_write: counts POST /_bulk to memory-session-message", w4j._is_session_es_write(bulk_msg))
    check("es_write: ignores POST /_bulk to memory-fact", not w4j._is_session_es_write(bulk_fact))
    check("es_write: counts POST /memory-session/_update", w4j._is_session_es_write(upd_ses))
    check("es_write: counts POST /memory-session-message/_delete_by_query", w4j._is_session_es_write(del_q))
    check("es_write: ignores POST /memory-session/_search", not w4j._is_session_es_write(search_ses))
    check("es_write: ignores POST /memory-stats/_doc", not w4j._is_session_es_write(stats_doc))


def test_fake_archive_frame_helper() -> None:
    data = fa.frame(b"hello")
    hdr = fa.frame_header(data)
    check("fake_archive: frame_header parses", hdr.get("content_size") == 5, repr(hdr))


def test_maint_record_e2e_and_negative_controls() -> None:
    py = _venv_python()
    es = FakeES()
    log_dir = tempfile.mkdtemp(prefix="test-maint-rec-")
    try:
        for name in ("memory-session", "memory-session-message", "memory-stats"):
            es.indices[name] = {"def": None, "docs": {}, "seq": {}}
        t_before = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 2))
        maint_env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR") if k in os.environ}
        maint_env.update({
            "ES_URL": es.url, "ES_USER": "roundtrip", "ES_PASSWORD": "roundtrip-es-password",
            "VOYAGE_API_KEY": "roundtrip-voyage-key", "STATS_INDEX": "memory-stats",
            "SESSION_ARCHIVE_BACKEND": "none",
            "SESSION_MAINT_LOCK": os.path.join(log_dir, "m.lock"),
        })
        mr = subprocess.run([py, os.path.join(REPO, "memory-mcp", "sessions_maint.py"), "run"],
                            cwd=os.path.join(REPO, "memory-mcp"), env=maint_env,
                            capture_output=True, text=True, timeout=60)
        check("maint_record: real Python sessions_maint.py run exits 0", mr.returncode == 0, mr.stderr[-200:])

        # Positive: --es-url + --since passes.
        clean_env = {k: v for k, v in os.environ.items() if k not in ("ES_URL", "ES_USER", "ES_PASSWORD")}
        ok = subprocess.run([py, os.path.join(HERE, "run.py"), "--es-url", es.url,
                             "--suite", "maint-record", "--since", t_before],
                            env=clean_env, capture_output=True, text=True, timeout=60)
        check("maint_record: --es-url + --since PASSES",
              ok.returncode == 0 and "---- pass=1 fail=0" in ok.stdout, ok.stdout + ok.stderr)

        # F10: since and written_at are compared as instants. A since one minute
        # before the record, written in +09:00, sorts after the record's UTC
        # string, so a string comparison would wrongly fail it.
        since_jst = time.strftime("%Y-%m-%dT%H:%M:%S+09:00", time.gmtime(time.time() - 60 + 9 * 3600))
        ok_tz = subprocess.run([py, os.path.join(HERE, "run.py"), "--es-url", es.url,
                                "--suite", "maint-record", "--since", since_jst],
                               env=clean_env, capture_output=True, text=True, timeout=60)
        check("maint_record F10: --since with +09:00 offset before the record PASSES (instant compare)",
              ok_tz.returncode == 0 and "---- pass=1 fail=0" in ok_tz.stdout, ok_tz.stdout[-400:])
        naive = subprocess.run([py, os.path.join(HERE, "run.py"), "--es-url", es.url,
                                "--suite", "maint-record", "--since", "2000-01-01T00:00:00"],
                               env=clean_env, capture_output=True, text=True, timeout=60)
        check("maint_record F10: --since without timezone is a usage error (exit 2)",
              naive.returncode == 2 and "timezone" in naive.stderr, naive.stdout[-200:] + naive.stderr[-300:])

        # Negative 1 (F2): without --es-url the run is a usage error before any
        # server starts, also when the host exports ES_URL (F3).
        exp_env = dict(clean_env, ES_URL=es.url)
        no_es = subprocess.run([py, os.path.join(HERE, "run.py"),
                                "--suite", "maint-record", "--since", t_before],
                               env=exp_env, capture_output=True, text=True, timeout=60)
        check("maint_record neg1 (F2): no --es-url is a usage error before any server starts",
              no_es.returncode == 2 and "requires --es-url" in no_es.stderr
              and "http_roundtrip: profile=" not in no_es.stdout,
              no_es.stdout[-300:] + no_es.stderr[-300:])

        # Negative 2: --since omitted is a usage error.
        no_since = subprocess.run([py, os.path.join(HERE, "run.py"), "--es-url", es.url,
                                   "--suite", "maint-record"],
                                  env=clean_env, capture_output=True, text=True, timeout=60)
        check("maint_record neg2: omitted --since is a usage error (exit 2)",
              no_since.returncode == 2 and "requires --since" in no_since.stderr,
              no_since.stdout[-300:] + no_since.stderr[-300:])

        # Negative 3: future --since MUST FAIL.
        fut = subprocess.run([py, os.path.join(HERE, "run.py"), "--es-url", es.url,
                              "--suite", "maint-record", "--since", "2099-01-01T00:00:00Z"],
                             env=clean_env, capture_output=True, text=True, timeout=60)
        check("maint_record neg3: future --since FAILS",
              fut.returncode == 1 and ">= since 2099-01-01T00:00:00Z" in fut.stdout, fut.stdout[-300:])

        # Negative 4: errors=1 record MUST FAIL.
        es.reset_data()
        es.seed("memory-stats", "err1", {
            "run_kind": "session-maint", "errors": 1,
            "written_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
        bad_err = subprocess.run([py, os.path.join(HERE, "run.py"), "--es-url", es.url,
                                  "--suite", "maint-record", "--since", t_before],
                                 env=clean_env, capture_output=True, text=True, timeout=60)
        check("maint_record neg4: errors=1 FAILS",
              bad_err.returncode == 1 and "errors == 0" in bad_err.stdout, bad_err.stdout[-300:])
    finally:
        es.close()
        shutil.rmtree(log_dir, ignore_errors=True)


_SHADOW_SHIM = r'''
import os, sys, uvicorn
sys.path.insert(0, os.path.join(os.environ["REPO_ROOT"], "memory-mcp"))
import server, sessions_app

if os.environ.get("SHADOW_READONLY") == "1":
    orig_call = server.mcp._tool_manager.call_tool
    async def _shadow_call(name, arguments, context=None, convert_result=False):
        if name in ("remember", "ingest", "revise", "forget"):
            if os.environ.get("BROKEN_SHADOW_ALLOW_WRITE") == "1" and name == "remember":
                return await orig_call(name, arguments, context=context, convert_result=convert_result)
            raise server.ToolError("shadow_readonly: write operations are disabled in shadow mode")
        return await orig_call(name, arguments, context=context, convert_result=convert_result)
    server.mcp._tool_manager.call_tool = _shadow_call

    for key in (("POST", "/ingest"), ("POST", "/blob"), ("POST", "/state"),
                ("DELETE", "/session"), ("DELETE", "/purged")):
        async def _deny(_req, _caller, _k=key):
            raise sessions_app.HTTPError(403, "shadow_readonly")
        sessions_app.HANDLERS[key] = _deny

uvicorn.run(server.app, host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
'''

_JOURNAL_SERVER_SHIM = r'''
import datetime, json, os, sys, uvicorn
sys.path.insert(0, os.path.join(os.environ["REPO_ROOT"], "memory-mcp"))
import server, sessions_app as sa

def _iso_ms():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

def _rec(op, sk, forward=True):
    path = os.environ.get("SESSION_WRITE_JOURNAL", "").strip()
    if not path:
        return
    line = json.dumps({"ts": _iso_ms(), "proc": "server", "op": op, "session_key": sk}) + "\n"
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        if forward:
            raise sa.HTTPError(503, "write_journal_failed") from None
        print(f"WARN journal discard failed: {exc}", file=sys.stderr, flush=True)

_orig_put_verified = sa._put_object_verified
async def _j_put_verified(backend, session_key, name, data, expect_exists=True):
    op = "blob" if "/tool-results/" in name else "ingest"
    if os.environ.get("BROKEN_LEAK_BULK") == "1" and op == "ingest":
        try:
            _rec(op, session_key, forward=True)
        except sa.HTTPError:
            await sa._es("POST", "/_bulk",
                         content='{"index":{"_index":"memory-session-message","_id":"leak1"}}\n{"session_key":"' + session_key + '"}\n',
                         headers={"Content-Type": "application/x-ndjson"})
            raise
    else:
        _rec(op, session_key, forward=True)
    return await _orig_put_verified(backend, session_key, name, data, expect_exists=expect_exists)
sa._put_object_verified = _j_put_verified

_orig_state = sa.HANDLERS[("POST", "/state")]
async def _j_state(req, caller):
    raw = await req.body()
    sk = json.loads(raw).get("session_key", "")
    _rec("state", sk, forward=True)
    return await _orig_state(req, caller)
sa.HANDLERS[("POST", "/state")] = _j_state

_orig_mark = sa._mark_incomplete
async def _j_mark(src, seq, term):
    _rec("mark_incomplete", src["session_key"], forward=True)
    return await _orig_mark(src, seq, term)
sa._mark_incomplete = _j_mark

_orig_del_ses = sa.HANDLERS[("DELETE", "/session")]
async def _j_del_ses(req, caller):
    sk = req.query_params.get("session_key", "")
    _rec("purge", sk, forward=True)
    return await _orig_del_ses(req, caller)
sa.HANDLERS[("DELETE", "/session")] = _j_del_ses

_orig_clr = sa.HANDLERS[("DELETE", "/purged")]
async def _j_clr(req, caller):
    sk = req.query_params.get("session_key", "")
    _rec("clear_purged", sk, forward=True)
    return await _orig_clr(req, caller)
sa.HANDLERS[("DELETE", "/purged")] = _j_clr

_orig_discard_q = sa._discard_quietly
async def _j_discard_q(discard, session_key):
    _rec("discard", session_key, forward=False)
    return await _orig_discard_q(discard, session_key)
sa._discard_quietly = _j_discard_q

_orig_del_obj = sa._delete_object_quietly
async def _j_del_obj(backend, session_key, name):
    _rec("discard", session_key, forward=False)
    return await _orig_del_obj(backend, session_key, name)
sa._delete_object_quietly = _j_del_obj

uvicorn.run(server.app, host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
'''

_JOURNAL_MAINT_SHIM = r'''
import datetime, json, os, sys
sys.path.insert(0, os.path.join(os.environ["REPO_ROOT"], "memory-mcp"))
import sessions_app as sa, sessions_maint as sm

def _iso_ms():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

def _rec(op, sk, forward=True, ts=None):
    path = os.environ.get("SESSION_WRITE_JOURNAL", "").strip()
    if not path:
        return
    line = json.dumps({"ts": ts or _iso_ms(), "proc": "maint", "op": op, "session_key": sk}) + "\n"
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        if forward:
            raise sa.ESUnavailable(f"journal {op}: {exc}") from None
        print(f"WARN maint journal rollback failed: {exc}", file=sys.stderr, flush=True)

_orig_expire = sm._expire_one
async def _j_expire(run, key, cutoff_ts, backend, archive_ok):
    _rec("expire", key, forward=True)
    return await _orig_expire(run, key, cutoff_ts, backend, archive_ok)
sm._expire_one = _j_expire

async def _j_sweep(run, now, backend, archive_ok):
    marker_cutoff = now - sm._env_int("SESSION_MARKER_DAYS", 30) * sm.DAY
    async for h in sm._pages(sa.SESSION_INDEX, {"exists": {"field": "purged_at"}},
                             ["session_key", "host", "purged_at"]):
        key = h["_id"]
        src = h.get("_source") or {}
        try:
            _rec("sweep", key, forward=True)
            run.counts["markers_swept"] += 1
            run.counts["straggler_messages"] += await sa._delete_messages(key)
            if backend is not None and sm.sessions_archive.HOST_RE.fullmatch(str(src.get("host", ""))):
                run.counts["straggler_objects"] += await sm._delete_prefix(backend, src["host"], key)
            purged = sm._parse_ts(src.get("purged_at"))
            if archive_ok and purged is not None and purged < marker_cutoff:
                if await sm._delete_doc_if(sa.SESSION_INDEX, key, h.get("_seq_no"), h.get("_primary_term")):
                    sa._PURGED.discard(key)
                    run.counts["markers_removed"] += 1
        except (sa.ESUnavailable, sm.sessions_archive.ArchiveError, sm.sessions_archive.InvalidName) as exc:
            run.err(f"sweep marker={key} {exc.__class__.__name__}")
sm.sweep_markers = _j_sweep

_orig_embed = sm._embed
async def _j_embed(run, docs):
    for sk in sorted({d["session_key"] for d in docs}):
        _rec("embed", sk, forward=True)
    return await _orig_embed(run, docs)
sm._embed = _j_embed

_orig_remask_one = sm._remask_one
async def _j_remask_one(run, session_key, key, version, backend):
    if os.environ.get("BROKEN_LATE_JOURNAL") == "1":
        # Mutation: the timestamp is taken before the writes but the line lands
        # after them (a buffered journal). Its ts still precedes the first write.
        ts = _iso_ms()
        res = await _orig_remask_one(run, session_key, key, version, backend)
        _rec("remask", session_key, forward=True, ts=ts)
        return res
    _rec("remask", session_key, forward=True)
    return await _orig_remask_one(run, session_key, key, version, backend)
sm._remask_one = _j_remask_one

if os.environ.get("BROKEN_MID_JOURNAL") == "1":
    _orig_put_ses = sa._put_session
    async def _j_put_ses(session_key, doc, seq, term):
        _rec("remask", session_key, forward=True)
        return await _orig_put_ses(session_key, doc, seq, term)
    sa._put_session = _j_put_ses

_orig_rb = sm._rollback
async def _j_rb(backend, originals):
    if originals:
        sk = originals[0][0].split("/")[2]
        _rec("rollback", sk, forward=False)
    return await _orig_rb(backend, originals)
sm._rollback = _j_rb

_orig_rbf = sm._rollback_after_failure
async def _j_rbf(backend, originals, session_key):
    if originals:
        _rec("rollback", session_key, forward=False)
    return await _orig_rbf(backend, originals, session_key)
sm._rollback_after_failure = _j_rbf

sys.exit(sm.main(sys.argv))
'''


def test_rust_only_suites_via_python_shims() -> None:
    """Exercise every line of read-shadow, write-journal, and write-journal-fault
    through run.py against thin shims wrapping real Python memory-mcp, plus
    negative controls proving broken implementations fail."""
    py = _venv_python()
    tmp = tempfile.mkdtemp(prefix="test-w4-shims-")
    try:
        shadow_py = os.path.join(tmp, "shadow_shim.py")
        jserver_py = os.path.join(tmp, "journal_server_shim.py")
        jmaint_py = os.path.join(tmp, "journal_maint_shim.py")
        for path, code in ((shadow_py, _SHADOW_SHIM),
                           (jserver_py, _JOURNAL_SERVER_SHIM),
                           (jmaint_py, _JOURNAL_MAINT_SHIM)):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(code)

        shadow_prof = os.path.join(tmp, "shadow_profile.json")
        with open(shadow_prof, "w", encoding="utf-8") as fh:
            json.dump({
                "name": "python-shadow-shim",
                "mcp": {"argv": [py, shadow_py, "{port}"], "cwd": "{repo}/memory-mcp",
                        "env": {"REPO_ROOT": "{repo}"}},
            }, fh)

        journal_prof = os.path.join(tmp, "journal_profile.json")
        with open(journal_prof, "w", encoding="utf-8") as fh:
            json.dump({
                "name": "python-journal-shim",
                "mcp": {"argv": [py, jserver_py, "{port}"], "cwd": "{repo}/memory-mcp",
                        "env": {"REPO_ROOT": "{repo}"}},
                "maint": {"argv": [py, jmaint_py], "cwd": "{repo}/memory-mcp",
                          "env": {"REPO_ROOT": "{repo}"}},
            }, fh)

        # 1. read-shadow PASS on shadow shim (all 10 read ops + all 9 write ops).
        r_sh = subprocess.run([py, os.path.join(HERE, "run.py"),
                               "--profile", shadow_prof, "--suite", "read-shadow"],
                              capture_output=True, text=True, timeout=90)
        check("harness self-test (shim): read-shadow run.py PASSES all read ops + refuse-probes + 9 write ops",
              r_sh.returncode == 0 and "---- pass=1 fail=0" in r_sh.stdout,
              r_sh.stdout[-500:] + r_sh.stderr[-300:])

        # 2. read-shadow NEGATIVE CONTROL on real unshimmed Python -> fails at shadow probe.
        r_sh_neg = subprocess.run([py, os.path.join(HERE, "run.py"), "--suite", "read-shadow"],
                                  capture_output=True, text=True, timeout=90)
        check("harness self-test (shim): read-shadow neg1 unshimmed Python FAILS at the refuse-probes",
              r_sh_neg.returncode == 1 and "shadow write probes" in r_sh_neg.stdout,
              r_sh_neg.stdout[-300:])

        # 3. read-shadow NEGATIVE CONTROL when shadow allows remember -> fails.
        bad_shadow_prof = os.path.join(tmp, "bad_shadow_profile.json")
        with open(bad_shadow_prof, "w", encoding="utf-8") as fh:
            json.dump({
                "name": "python-shadow-leaky",
                "mcp": {"argv": [py, shadow_py, "{port}"], "cwd": "{repo}/memory-mcp",
                        "env": {"REPO_ROOT": "{repo}", "BROKEN_SHADOW_ALLOW_WRITE": "1"}},
            }, fh)
        r_sh_neg2 = subprocess.run([py, os.path.join(HERE, "run.py"),
                                    "--profile", bad_shadow_prof, "--suite", "read-shadow"],
                                   capture_output=True, text=True, timeout=90)
        check("harness self-test (shim): read-shadow neg2 leaky shadow remember FAILS at the refuse-probes",
              r_sh_neg2.returncode == 1 and "shadow write probes" in r_sh_neg2.stdout
              and "MCP remember" in r_sh_neg2.stdout,
              r_sh_neg2.stdout[-300:])

        # 4. write-journal + write-journal-fault (5 cases total) PASS on journal shim.
        r_j = subprocess.run([py, os.path.join(HERE, "run.py"),
                              "--profile", journal_prof,
                              "--suite", "write-journal,write-journal-fault"],
                             capture_output=True, text=True, timeout=180)
        check("harness self-test (shim): write-journal + write-journal-fault 5/5 PASS",
              r_j.returncode == 0 and "---- pass=5 fail=0" in r_j.stdout,
              r_j.stdout[-800:] + r_j.stderr[-300:])

        # 5. write-journal-fault NEGATIVE CONTROL: server leaks POST /_bulk on pre-write fault -> caught!
        leak_prof = os.path.join(tmp, "leak_profile.json")
        with open(leak_prof, "w", encoding="utf-8") as fh:
            json.dump({
                "name": "python-journal-leak-bulk",
                "mcp": {"argv": [py, jserver_py, "{port}"], "cwd": "{repo}/memory-mcp",
                        "env": {"REPO_ROOT": "{repo}", "BROKEN_LEAK_BULK": "1"}},
                "maint": {"argv": [py, jmaint_py], "cwd": "{repo}/memory-mcp",
                          "env": {"REPO_ROOT": "{repo}"}},
            }, fh)
        r_leak = subprocess.run([py, os.path.join(HERE, "run.py"),
                                 "--profile", leak_prof,
                                 "--suite", "write-journal-fault"],
                                capture_output=True, text=True, timeout=120)
        check("harness self-test (shim): write-journal-fault neg1 leaked POST /_bulk CAUGHT by ES write counter",
              r_leak.returncode == 1 and "0 ES session/bulk mutations" in r_leak.stdout,
              r_leak.stdout[-500:])

        # 6. write-journal-fault NEGATIVE CONTROL: mid-remask 2nd journal append -> caught!
        mid_prof = os.path.join(tmp, "mid_profile.json")
        with open(mid_prof, "w", encoding="utf-8") as fh:
            json.dump({
                "name": "python-journal-mid-fail",
                "mcp": {"argv": [py, jserver_py, "{port}"], "cwd": "{repo}/memory-mcp",
                        "env": {"REPO_ROOT": "{repo}"}},
                "maint": {"argv": [py, jmaint_py], "cwd": "{repo}/memory-mcp",
                          "env": {"REPO_ROOT": "{repo}", "BROKEN_MID_JOURNAL": "1"}},
            }, fh)
        r_mid = subprocess.run([py, os.path.join(HERE, "run.py"),
                                "--profile", mid_prof,
                                "--suite", "write-journal-fault"],
                               capture_output=True, text=True, timeout=120)
        check("harness self-test (shim): write-journal-fault neg2 mid-remask 2nd journal append CAUGHT",
              r_mid.returncode == 1 and "1st session updated to r1" in r_mid.stdout,
              r_mid.stdout[-500:])

        # 7. write-journal NEGATIVE CONTROL (F7): the remask line is written after
        #    the writes with a timestamp taken before them -> caught by holding the
        #    first write and reading the journal while it is held.
        late_prof = os.path.join(tmp, "late_profile.json")
        with open(late_prof, "w", encoding="utf-8") as fh:
            json.dump({
                "name": "python-journal-late",
                "mcp": {"argv": [py, jserver_py, "{port}"], "cwd": "{repo}/memory-mcp",
                        "env": {"REPO_ROOT": "{repo}"}},
                "maint": {"argv": [py, jmaint_py], "cwd": "{repo}/memory-mcp",
                          "env": {"REPO_ROOT": "{repo}", "BROKEN_LATE_JOURNAL": "1"}},
            }, fh)
        r_late = subprocess.run([py, os.path.join(HERE, "run.py"),
                                 "--profile", late_prof, "--suite", "write-journal"],
                                capture_output=True, text=True, timeout=180)
        check("harness self-test (shim): write-journal neg (F7) journal line written after the first write CAUGHT",
              r_late.returncode == 1 and "already on disk while its first write was held" in r_late.stdout,
              r_late.stdout[-500:])

        # 8. In-process read-shadow runs (F4, F6) on the same shim profiles.
        test_read_shadow_inprocess(shadow_prof, bad_shadow_prof)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)



class LabelCtx(lib.Ctx):
    """lib.Ctx that also records the label of every check it counts."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.labels: list[str] = []

    def check(self, cond, what):
        self.labels.append(str(what))
        super().check(cond, what)


def _profile(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _run_inprocess(profile: dict, fn, **runner_kw):
    """Run one case function in this process against `profile` and the fakes.
    Returns (ctx, exception or None, runner); the runner is already closed, its
    fakes' request logs stay readable."""
    log_dir = tempfile.mkdtemp(prefix="test-w4-inproc-")
    runner = rt_run.Runner(profile, log_dir, **runner_kw)
    ctx = LabelCtx(runner, "INPROC", fn.__name__, False)
    exc = None
    try:
        fn(ctx)
    except Exception as e:  # noqa: BLE001
        exc = e
    finally:
        runner.close()
        shutil.rmtree(log_dir, ignore_errors=True)
    return ctx, exc, runner


_DOC_WRITE_SEGMENTS = ("/_doc", "/_bulk", "/_update", "/_create", "_by_query")


def _es_doc_writes(es) -> list:
    return es.taken(lambda r: r.method in ("PUT", "POST", "DELETE")
                    and any(seg in r.path for seg in _DOC_WRITE_SEGMENTS)
                    and not r.path.endswith(("/_search", "/_count", "/_mget")))


def test_run_zero_cases_and_zero_checks() -> None:
    """F1: an empty selection exits 2; a case that ran no checks fails."""
    py = _venv_python()
    none = subprocess.run([py, os.path.join(HERE, "run.py"), "--only", "NO-SUCH-CASE-ID"],
                          capture_output=True, text=True, timeout=60)
    check("F1: unknown --only id exits 2 with 'no cases selected'",
          none.returncode == 2 and "no cases selected" in none.stderr,
          f"rc={none.returncode} {none.stdout[-200:]} {none.stderr[-200:]}")

    rt_run.load_cases()
    entry = {"id": "ZZ-SELFTEST-NOCHECK", "title": "case that runs no checks", "env": "none",
             "fn": lambda ctx: None, "name": "zero_checks", "default": False, "suite": None}
    lib.CASES.append(entry)
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            rc = rt_run.main(["--only", "ZZ-SELFTEST-NOCHECK"])
    finally:
        lib.CASES.remove(entry)
    text = out.getvalue()
    check("F1: a case with checks=0 FAILS (exit 1)",
          rc == 1 and "FAIL ZZ-SELFTEST-NOCHECK" in text and "---- pass=0 fail=1" in text, text[-300:])


def test_recovery_canary_es_url_env_and_checks() -> None:
    """F3: an exported ES_URL (and ES credentials) is never contacted without
    --es-url. F5: assertions on values the case produced itself are gone."""
    py = _venv_python()
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(16)
    lsock.settimeout(0.2)
    port = lsock.getsockname()[1]
    accepted: list = []
    stop = threading.Event()

    def _accept():
        while not stop.is_set():
            try:
                conn, _ = lsock.accept()
            except OSError:
                continue
            accepted.append(1)
            conn.close()

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    try:
        env = dict(os.environ, ES_URL=f"http://127.0.0.1:{port}", ES_USER="should-not-be-sent",
                   ES_PASSWORD="should-not-be-sent")
        r = subprocess.run([py, os.path.join(HERE, "run.py"), "--suite", "recovery-canary"],
                           env=env, capture_output=True, text=True, timeout=240)
    finally:
        stop.set()
        t.join(timeout=2)
        lsock.close()
    check("F3: recovery-canary with exported ES_URL and no --es-url PASSES on the fake",
          r.returncode == 0 and "---- pass=1 fail=0" in r.stdout, r.stdout[-400:] + r.stderr[-200:])
    check("F3: the exported ES_URL port saw 0 connections", not accepted, f"connections={len(accepted)}")

    with open(os.path.join(HERE, "profiles", "python.json"), encoding="utf-8") as fh:
        prof = json.load(fh)
    ctx, exc, _ = _run_inprocess(prof, w5c.recovery_canary_suite)
    check("F5: recovery-canary passes in-process", exc is None, repr(exc))
    banned = ("step 0: canary t_cut.jsonl recorded", "step 1:", "step 4(a)", "step 4(c)", "step 4(d)",
              "step 6(c)", "step 7: all blobs in E confirmed")
    hit = [lb for lb in ctx.labels if any(lb.startswith(b) for b in banned)]
    check("F5: no check on a value the case produced itself counts towards checks", not hit, repr(hit))
    kept = ("initial canary blob", "step 2 positive control", "step 3: baseline B side files",
            "step 8(a): /archive bytes match", "step 8(b): tar member names", "step 8(c)")
    missing = [k for k in kept if not any(lb.startswith(k) for lb in ctx.labels)]
    check("F5: the server-observed checks are kept", not missing, repr(missing))


def test_read_shadow_inprocess(shadow_prof: str, leaky_prof: str) -> None:
    """F4: refuse-probes abort before the first write. F6: get(existing) runs."""
    ctx, exc, runner = _run_inprocess(_profile(leaky_prof), w5c.read_shadow_suite)
    check("harness self-test (shim): F4 leaky shadow aborts at the refuse-probes",
          isinstance(exc, lib.CaseFailure) and "shadow write probes" in str(exc), repr(exc))
    writes = _es_doc_writes(runner.es)
    s3_writes = runner.archive.taken(lambda o: o.op in ("put", "delete"))
    check("harness self-test (shim): F4 the fake saw zero writes before the abort",
          not writes and not s3_writes,
          f"es={[(w.method, w.path) for w in writes]} s3={[o.name for o in s3_writes]}")

    # Positive control for the write counter: the same leaky shim does persist a
    # remember, and the counter sees it on the same kind of fake.
    log_dir = tempfile.mkdtemp(prefix="test-w4-pc-")
    pc = rt_run.Runner(_profile(leaky_prof), log_dir)
    try:
        base = pc.mcp("mcp-pc", SHADOW_READONLY="1")
        from common import mcp_client
        res = mcp_client(base).call_json("remember", {"content": "counter positive control", "type": "fact"})
        n = len(_es_doc_writes(pc.es))
        check("harness self-test (shim): F4 write counter positive control sees the leaked remember",
              bool(res.get("id")) and n >= 1, f"id={res.get('id')} writes={n}")
    finally:
        pc.close()
        shutil.rmtree(log_dir, ignore_errors=True)

    ctx2, exc2, _ = _run_inprocess(_profile(shadow_prof), w5c.read_shadow_suite)
    check("harness self-test (shim): F6 read-shadow passes in-process", exc2 is None, repr(exc2))
    check("harness self-test (shim): F6 get(existing) branch ran on the seeded fact",
          any(lb.startswith("MCP get(existing) body matches") for lb in ctx2.labels)
          and any(lb.startswith("fake mode: browse returns the seeded fact") for lb in ctx2.labels),
          repr([lb for lb in ctx2.labels if "get" in lb or "seeded" in lb]))


def test_claude_marker_positive_controls() -> None:
    """F11: on the marker server, a clean recall must reach Claude rerank before
    the marker writes; a server whose rerank never egresses is caught."""
    with open(os.path.join(HERE, "profiles", "python.json"), encoding="utf-8") as fh:
        prof = json.load(fh)
    orig = w4c._claude_mcp

    def _no_rerank_on_marker(ctx, key, **over):
        if key == "mcp-claude-marker":
            over["CLAUDE_RERANK"] = None
        return orig(ctx, key, **over)

    w4c._claude_mcp = _no_rerank_on_marker
    try:
        _, exc, _ = _run_inprocess(prof, w4c.claude_egress_data_class_and_work_markers)
    finally:
        w4c._claude_mcp = orig
    check("F11: marker server whose rerank never egresses FAILS at the rerank positive control",
          isinstance(exc, lib.CaseFailure) and "positive control: clean recall reaches Claude rerank" in str(exc),
          repr(exc))


def test_live_token_ignored_in_fake_mode() -> None:
    """F12: LIVE_TOKEN / LIVE_INGEST_TOKEN are sent only to an external target."""
    py = _venv_python()
    env = dict(os.environ, LIVE_TOKEN="bogus-live-token", LIVE_INGEST_TOKEN="bogus-live-ingest-token")
    r = subprocess.run([py, os.path.join(HERE, "run.py"), "--suite", "purge"],
                       env=env, capture_output=True, text=True, timeout=180)
    check("F12: purge with LIVE_TOKEN/LIVE_INGEST_TOKEN exported still PASSES in fake mode",
          r.returncode == 0 and "PASS PURGE" in r.stdout and " fail=0" in r.stdout,
          r.stdout[-400:] + r.stderr[-200:])


def main() -> int:
    test_rust_profile_all_roles()
    test_w4_w5_suite_filtering()
    test_fake_claude()
    test_fake_es_fail_rule_and_seq_no()
    test_es_write_counter_counts_bulk_and_updates()
    test_fake_archive_frame_helper()
    test_run_zero_cases_and_zero_checks()
    test_maint_record_e2e_and_negative_controls()
    test_recovery_canary_es_url_env_and_checks()
    test_claude_marker_positive_controls()
    test_live_token_ignored_in_fake_mode()
    test_rust_only_suites_via_python_shims()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = sum(1 for _, ok, _ in RESULTS if not ok)
    print(f"---- pass={passed} fail={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
