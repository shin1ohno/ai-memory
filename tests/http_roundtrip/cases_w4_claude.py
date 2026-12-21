"""PR #42 Claude rerank/enrich/enrich-embed contract cases (CLAUDE-ENRICH suite).

Covers:
  - CLAUDE_RERANK=1 with MEMORY_DATA_CLASS=personal and API failure fail-open
  - CLAUDE_ENRICH=1 + CLAUDE_ENRICH_EMBED=1 (and without CLAUDE_ENRICH_EMBED) and fail-open
  - Egress restriction when MEMORY_DATA_CLASS != personal or WORK_DATA_MARKERS matches
  - Secret non-leakage (ANTHROPIC_API_KEY absent from stderr logs)
"""

from __future__ import annotations

import json

from common import mcp_client
from lib import case

ANTHROPIC_KEY = "roundtrip-anthropic-key"


def _claude_mcp(ctx, key, **over):
    claude = ctx.env.claude
    claude.clear()
    claude.mode.clear()
    env = {
        "CLAUDE_API_BASE_URL": claude.url,
        "ANTHROPIC_API_KEY": ANTHROPIC_KEY,
        "MEMORY_DATA_CLASS": "personal",
    }
    env.update(over)
    return ctx.env.mcp(key, **env)


def _hit_ids(recall_res: dict) -> list[str]:
    return [h.get("doc_id") or h.get("id") for h in recall_res.get("hits", [])]


@case("CLAUDE-ENRICH", "CLAUDE_RERANK=1 reorders recall and fails open on API error",
      "mcp-claude-rerank", default=False, suite="claude-enrich")
def claude_rerank_enabled_and_fail_open(ctx):
    es = ctx.env.es
    es.reset_data()
    base = _claude_mcp(ctx, "mcp-claude-rerank", CLAUDE_RERANK="1")
    try:
        u = mcp_client(base)
        r1 = u.call_json("remember", {"content": "alpha personal note", "type": "fact"})
        r2 = u.call_json("remember", {"content": "beta personal note", "type": "fact"})

        ctx.env.claude.clear()
        ctx.env.claude.mode["order"] = [1, 0]
        res_rev = u.call_json("recall", {"query": "personal note", "top_k": 5})
        ids_rev = _hit_ids(res_rev)
        ctx.check(len(ctx.env.claude.taken()) >= 1, "Claude /v1/messages called for rerank")
        ctx.eq(set(ids_rev), {r1["id"], r2["id"]}, "rerank keeps both results")

        ctx.env.claude.clear()
        ctx.env.claude.mode["order"] = [0, 1]
        res_fwd = u.call_json("recall", {"query": "personal note", "top_k": 5})
        ids_fwd = _hit_ids(res_fwd)
        ctx.eq(ids_rev, list(reversed(ids_fwd)), "rerank order=[1,0] reverses order=[0,1]")

        # API 500 error -> Claude was called, and recall fails open returning hits.
        ctx.env.claude.clear()
        ctx.env.claude.mode.clear()
        ctx.env.claude.mode["status"] = 500
        res_err = u.call_json("recall", {"query": "personal note", "top_k": 5})
        ctx.check(len(ctx.env.claude.taken()) >= 1, "Claude called during fail-open recall (500)")
        ctx.eq(set(_hit_ids(res_err)), {r1["id"], r2["id"]}, "rerank fails open on Claude 500")

        # Malformed JSON answer -> Claude was called, and recall still fails open.
        ctx.env.claude.clear()
        ctx.env.claude.mode.clear()
        ctx.env.claude.mode["malformed"] = True
        res_bad = u.call_json("recall", {"query": "personal note", "top_k": 5})
        ctx.check(len(ctx.env.claude.taken()) >= 1, "Claude called during fail-open recall (malformed)")
        ctx.eq(set(_hit_ids(res_bad)), {r1["id"], r2["id"]}, "rerank fails open on malformed JSON")

        log = ctx.env.output("mcp-claude-rerank")
        ctx.check(ANTHROPIC_KEY not in log, "ANTHROPIC_API_KEY not leaked in rerank logs")
    finally:
        ctx.env.claude.mode.clear()
        ctx.env.stop("mcp-claude-rerank")


@case("CLAUDE-ENRICH", "CLAUDE_ENRICH=1 + CLAUDE_ENRICH_EMBED=1 stores enrichment & fails open",
      "mcp-claude-enrich", default=False, suite="claude-enrich")
def claude_enrich_and_embed_and_fail_open(ctx):
    es = ctx.env.es
    es.reset_data()
    voyage = ctx.env.voyage
    base = _claude_mcp(ctx, "mcp-claude-enrich", CLAUDE_ENRICH="1", CLAUDE_ENRICH_EMBED="1")
    try:
        u = mcp_client(base)
        ctx.env.claude.clear()
        voyage.clear()
        ctx.env.claude.mode["enrichment"] = {
            "tags": ["topic-a"],
            "summary": "Enriched summary.",
            "context_header": "Context: unit enrich.",
        }
        res = u.call_json("remember", {"content": "my personal memory", "type": "fact",
                                       "tags": ["orig"]})
        ctx.check(len(ctx.env.claude.taken()) >= 1, "Claude called for enrich")
        doc = es.indices["memory-fact"]["docs"].get(res["id"])
        ctx.check(doc is not None, "stored in ES")
        ctx.eq(doc.get("tags"), ["orig"], "top-level tags untouched")
        enr = doc.get("enrichment") or {}
        ctx.eq(enr.get("tags"), ["topic-a"], "enrichment.tags stored")
        ctx.eq(enr.get("summary"), "Enriched summary.", "enrichment.summary stored")
        ctx.eq(enr.get("context_header"), "Context: unit enrich.", "enrichment.context_header stored")
        ctx.check(bool(enr.get("model")), "enrichment.model recorded")

        v_reqs = voyage.taken()
        ctx.check(any("Context: unit enrich." in json.dumps(r.json()) for r in v_reqs),
                  "context_header prepended to embedding input")

        # API error -> Claude was called, remember still succeeds without enrichment.
        ctx.env.claude.clear()
        ctx.env.claude.mode.clear()
        ctx.env.claude.mode["status"] = 502
        res2 = u.call_json("remember", {"content": "second personal memory", "type": "fact"})
        ctx.check(len(ctx.env.claude.taken()) >= 1, "Claude called during fail-open enrich")
        doc2 = es.indices["memory-fact"]["docs"].get(res2["id"])
        ctx.check(doc2 is not None and "enrichment" not in doc2, "stored without enrichment on 502")

        log = ctx.env.output("mcp-claude-enrich")
        ctx.check(ANTHROPIC_KEY not in log, "ANTHROPIC_API_KEY not leaked in enrich logs")
    finally:
        ctx.env.claude.mode.clear()
        ctx.env.stop("mcp-claude-enrich")

    # CLAUDE_ENRICH=1 without CLAUDE_ENRICH_EMBED: enrichment stored, NOT prepended to embedding input.
    base_no_emb = _claude_mcp(ctx, "mcp-claude-enrich-noemb", CLAUDE_ENRICH="1", CLAUDE_ENRICH_EMBED=None)
    try:
        u2 = mcp_client(base_no_emb)
        ctx.env.claude.clear()
        voyage.clear()
        ctx.env.claude.mode["enrichment"] = {
            "tags": ["topic-b"],
            "summary": "Stored only.",
            "context_header": "Context: no-embed-sentinel.",
        }
        res3 = u2.call_json("remember", {"content": "third personal memory", "type": "fact"})
        ctx.check(len(ctx.env.claude.taken()) >= 1, "Claude called when CLAUDE_ENRICH_EMBED is unset")
        doc3 = es.indices["memory-fact"]["docs"].get(res3["id"])
        ctx.eq((doc3.get("enrichment") or {}).get("context_header"), "Context: no-embed-sentinel.",
               "enrichment stored without CLAUDE_ENRICH_EMBED")
        v_reqs2 = voyage.taken()
        ctx.check(len(v_reqs2) >= 1, "embedding requested without CLAUDE_ENRICH_EMBED")
        ctx.check(not any("Context: no-embed-sentinel." in json.dumps(r.json()) for r in v_reqs2),
                  "context_header NOT prepended when CLAUDE_ENRICH_EMBED is unset")
    finally:
        ctx.env.claude.mode.clear()
        ctx.env.stop("mcp-claude-enrich-noemb")


@case("CLAUDE-ENRICH", "data-class and WORK_DATA_MARKERS block egress to Claude API",
      "mcp-claude-egress", default=False, suite="claude-enrich")
def claude_egress_data_class_and_work_markers(ctx):
    es = ctx.env.es
    es.reset_data()
    base_work = _claude_mcp(ctx, "mcp-claude-workclass", MEMORY_DATA_CLASS=None,
                            CLAUDE_ENRICH="1", CLAUDE_RERANK="1")
    try:
        u = mcp_client(base_work)
        # Store 2 facts so recall has len(head) >= 2 and actually reaches rerank.egress_allowed.
        u.call_json("remember", {"content": "unclassified alpha memory", "type": "fact"})
        u.call_json("remember", {"content": "unclassified beta memory", "type": "fact"})
        r_unc = u.call_json("recall", {"query": "unclassified memory", "top_k": 5})
        ctx.check(len(_hit_ids(r_unc)) >= 2, "recall returns >= 2 hits for rerank egress check")
        ctx.eq(len(ctx.env.claude.taken()), 0, "no Claude egress when MEMORY_DATA_CLASS != personal")
    finally:
        ctx.env.claude.mode.clear()
        ctx.env.stop("mcp-claude-workclass")

    es.reset_data()
    base_marker = _claude_mcp(ctx, "mcp-claude-marker", MEMORY_DATA_CLASS="personal",
                              WORK_DATA_MARKERS="acme", CLAUDE_ENRICH="1", CLAUDE_RERANK="1")
    try:
        u = mcp_client(base_marker)
        # Positive controls on this same server, before any marker write:
        # a clean personal memory reaches Claude enrich ...
        ctx.env.claude.clear()
        u.call_json("remember", {"content": "hobby garden personal note", "type": "fact",
                                 "tags": ["hobby"]})
        ctx.check(len(ctx.env.claude.taken()) >= 1,
                  "positive control: clean personal memory reaches Claude enrich")
        u.call_json("remember", {"content": "hobby garden second note", "type": "fact",
                                 "tags": ["hobby"]})
        # ... and a recall over clean candidates only reaches Claude rerank.
        ctx.env.claude.clear()
        r_clean = u.call_json("recall", {"query": "hobby garden", "top_k": 5})
        ctx.check(len(_hit_ids(r_clean)) >= 2, "clean recall returns >= 2 candidates for rerank")
        ctx.check(len(ctx.env.claude.taken()) >= 1,
                  "positive control: clean recall reaches Claude rerank")

        # Tag marker blocks enrich egress.
        ctx.env.claude.clear()
        acme = u.call_json("remember", {"content": "acme hobby garden note", "type": "fact",
                                        "tags": ["acme"]})
        ctx.eq(len(ctx.env.claude.taken()), 0, "WORK_DATA_MARKERS tag blocks Claude enrich egress")

        # Dataset marker blocks enrich egress on ingest.
        ctx.env.claude.clear()
        u.call_json("ingest", {"document": "acme internal design doc", "dataset": "acme-docs"})
        ctx.eq(len(ctx.env.claude.taken()), 0, "WORK_DATA_MARKERS dataset blocks Claude enrich egress")

        # One work-sensitive candidate in recall skips rerank for all candidates.
        ctx.env.claude.clear()
        r_mix = u.call_json("recall", {"query": "hobby garden", "top_k": 5})
        mix_ids = _hit_ids(r_mix)
        ctx.check(len(mix_ids) >= 2 and acme.get("id") in mix_ids,
                  f"recall returns clean and acme candidates: {mix_ids}")
        ctx.eq(len(ctx.env.claude.taken()), 0, "WORK_DATA_MARKERS candidate blocks Claude rerank egress")
    finally:
        ctx.env.claude.mode.clear()
        ctx.env.stop("mcp-claude-marker")
