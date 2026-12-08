"""Stdlib-only Claude Messages API client for the memory-keeper judge.

Used by claude_judge when KEEPER_JUDGE=api. Raw HTTP rather than the anthropic
SDK because the keeper runs on the system python3 with no third-party packages.

  ANTHROPIC_API_KEY    the key; read from the environment on every call
  CLAUDE_API_BASE_URL  default https://api.anthropic.com. Not ANTHROPIC_BASE_URL:
                       the `claude -p` fallback would pick that one up as well

Every failure raises ClaudeAPIError, and its text is built only from constants, an
exception class name and an HTTP status. Never str(exc) and never the body:
http.client quotes a malformed header value (the key) in its ValueError, and a
gateway's error page can echo the request headers.
"""

from __future__ import annotations

import json
import os
import urllib.request

API_VERSION = "2026-10-21"
# Thinking counts towards max_tokens, so the cap is far above a verdict's size.
MAX_TOKENS = 16000
EFFORT = "medium"
# RECONCILE_MODEL / CONSOLIDATE_MODEL hold CLI aliases; the API takes model ids.
MODEL_IDS = {
    "haiku": "claude-haiku-5-5",
    "sonnet": "claude-sonnet-5-5",
    "opus": "claude-opus-5-5",
}


class ClaudeAPIError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib re-sends every header, x-api-key included, to a redirect's target."""

    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def complete(prompt, model, timeout):
    """One request, no retry: the caller's fallback is the retry. Returns the text."""
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not key:
        raise ClaudeAPIError("ANTHROPIC_API_KEY is not set")
    base = os.environ.get("CLAUDE_API_BASE_URL", "https://api.anthropic.com").rstrip("/")
    body = {
        "model": MODEL_IDS.get(model, model),
        "max_tokens": MAX_TOKENS,
        "output_config": {"effort": EFFORT},
        "messages": [{"role": "user", "content": prompt}],
    }
    headers = {
        "x-api-key": key,
        "anthropic-version": API_VERSION,
        "content-type": "application/json",
    }
    try:
        req = urllib.request.Request(base + "/v1/messages", method="POST", headers=headers,
                                     data=json.dumps(body).encode("utf-8"))
        with _opener.open(req, timeout=timeout) as resp:
            message = json.loads(resp.read())
        stop_reason = message["stop_reason"]
        text = "".join(b["text"] for b in message["content"] if b["type"] == "text")
    except Exception as exc:  # noqa: BLE001 — any failure means "no API verdict"
        raise ClaudeAPIError(
            f"{type(exc).__name__} {getattr(exc, 'code', '')}".strip()) from None
    if stop_reason != "end_turn":
        # refusal / max_tokens: the text is absent or cut off.
        raise ClaudeAPIError("the response did not end normally")
    if key in text:
        # The verdict is logged and stored by the callers.
        raise ClaudeAPIError("the response contains the API key")
    return text
