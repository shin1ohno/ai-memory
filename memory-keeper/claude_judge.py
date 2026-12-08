"""The memory-keeper judge: claude -p (subscription), or the Claude API.

KEEPER_JUDGE=api asks the Messages API first (claude_api.py) and falls back to the
CLI below when that gives no usable verdict. Unset or any other value: CLI only.

The CLI call is pure inference: no MCP tools, no elevated permissions. Invocation
contract (§6):
  [CLAUDE_BIN, "-p", prompt, "--output-format", "json", "--model", model,
   "--strict-mcp-config", "--mcp-config", "{}"]
via subprocess.run(capture_output=True, timeout=120). The `--output-format json`
envelope wraps the model text in a "result" field; strip any code fences, then
parse the inner strict JSON verdict. 1 retry on failure, else raise JudgeError so
the caller can leave the fact raw (re-picked next tick).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

import claude_api


class JudgeError(Exception):
    pass


def _strip_fences(text):
    s = text.strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z0-9_-]*[ \t]*\n?", "", s)
        s = re.sub(r"\n?```$", "", s)
    return s.strip()


def _run_once(prompt, model, timeout):
    claude_bin = os.environ.get("CLAUDE_BIN", "/Users/shin1ohno/.local/bin/claude")
    cmd = [
        claude_bin,
        "-p",
        prompt,
        "--output-format",
        "json",
        "--model",
        model,
        "--strict-mcp-config",
        "--mcp-config",
        # claude >=2.1 requires an mcpServers record; "{}" is rejected with
        # "mcpServers: expected record, received undefined". Empty servers =
        # no tools, matching the pure-inference judge contract (§6).
        '{"mcpServers": {}}',
    ]
    # `claude -p` prefers ANTHROPIC_API_KEY over the subscription token. The keeper
    # shares its env file with the server, so without this a key added there for the
    # API features would also move this call to metered billing, and a bad key would
    # take the fallback down together with the API path.
    env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    if proc.returncode != 0:
        raise JudgeError(f"claude exit {proc.returncode}: {(proc.stderr or '')[:400]}")
    try:
        envelope = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise JudgeError(f"claude envelope not JSON: {exc}")
    inner = envelope.get("result")
    if not isinstance(inner, str):
        raise JudgeError("claude envelope missing string 'result'")
    return _strip_fences(inner)


def _api_verdict(prompt, model, timeout):
    """The Claude API's verdict, or None when the CLI has to answer instead."""
    try:
        verdict = json.loads(_strip_fences(claude_api.complete(prompt, model, timeout)))
    except (claude_api.ClaudeAPIError, json.JSONDecodeError) as exc:
        print(f"judge: no Claude API verdict ({exc}); using claude -p", file=sys.stderr)
        return None
    if not isinstance(verdict, dict):
        print("judge: Claude API verdict is not an object; using claude -p", file=sys.stderr)
        return None
    return verdict


def judge_json(prompt, model, timeout=120, retries=1):
    """Return the judge's parsed JSON verdict. With KEEPER_JUDGE=api the Claude API
    is asked once first. Otherwise, and when it gives no verdict, run claude -p and
    raise JudgeError after `retries` retries if the call fails or the inner payload
    is not valid JSON."""
    if os.environ.get("KEEPER_JUDGE", "").strip().lower() == "api":
        verdict = _api_verdict(prompt, model, timeout)
        if verdict is not None:
            return verdict
    last = None
    for _ in range(retries + 1):
        try:
            inner = _run_once(prompt, model, timeout)
            return json.loads(inner)
        except (JudgeError, json.JSONDecodeError, subprocess.TimeoutExpired, OSError) as exc:
            last = exc
    raise JudgeError(f"claude judge failed after {retries + 1} attempts: {last}")
