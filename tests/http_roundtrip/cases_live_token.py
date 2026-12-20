"""LIVE-TOKEN suite: real-token verification against a running auth-proxy.

Excluded from the default `run.py` run; activated only with `--suite live-token`
(typically alongside `--proxy-url <url>`). Never logs or raises raw tokens or
client secrets.
"""

from __future__ import annotations

import base64
import json
import os
from urllib.parse import urlencode

import lib
from lib import case

_DEFAULT_INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "http-roundtrip-live-token", "version": "1"},
    },
}


def _redact(text: str, secrets: list[str]) -> str:
    out = text
    for s in secrets:
        if s and len(s) >= 4:
            out = out.replace(s, "<redacted>")
    return out


def _read_credentials_file(path: str) -> tuple[str, str]:
    vals: dict[str, str] = {}
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip().strip('"').strip("'")
    cid = vals.get("MEMORY_MIRROR_CLIENT_ID") or vals.get("CLIENT_ID") or ""
    csec = vals.get("MEMORY_MIRROR_CLIENT_SECRET") or vals.get("CLIENT_SECRET") or ""
    return cid, csec


def _fetch_client_credentials(token_url: str, client_id: str, client_secret: str,
                              audience: str, secrets: list[str]) -> tuple[int, str | None]:
    secrets.append(client_secret)
    basic = base64.b64encode(f"{client_id}:{client_secret}".encode("utf-8")).decode("ascii")
    form = {"grant_type": "client_credentials"}
    if audience:
        form["audience"] = audience
    resp = lib.request(
        "POST",
        token_url,
        headers={
            "Authorization": f"Basic {basic}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        body=urlencode(form),
    )
    if resp.status != 200:
        return resp.status, None
    data = resp.json_or_text()
    tok = data.get("access_token") if isinstance(data, dict) else None
    if isinstance(tok, str) and tok:
        secrets.append(tok)
        return 200, tok
    return resp.status, None


def _resolve_live_token(secrets: list[str]) -> str:
    tok = os.environ.get("LIVE_TOKEN", "").strip()
    if tok:
        secrets.append(tok)
        return tok
    token_url = os.environ.get("LIVE_TOKEN_URL", "").strip()
    cid = os.environ.get("LIVE_CLIENT_ID", "").strip()
    csec = os.environ.get("LIVE_CLIENT_SECRET", "").strip()
    creds_file = os.environ.get("LIVE_CREDENTIALS_FILE", "").strip()
    if creds_file and (not cid or not csec):
        fcid, fcsec = _read_credentials_file(creds_file)
        cid = cid or fcid
        csec = csec or fcsec
    if token_url and cid and csec:
        aud = os.environ.get("LIVE_AUDIENCE", "memory").strip()
        status, fetched = _fetch_client_credentials(token_url, cid, csec, aud, secrets)
        if status != 200 or not fetched:
            raise RuntimeError(f"failed to fetch live token from LIVE_TOKEN_URL (HTTP {status})")
        return fetched
    raise RuntimeError(
        "live-token suite requires LIVE_TOKEN or LIVE_TOKEN_URL with "
        "LIVE_CLIENT_ID/LIVE_CLIENT_SECRET (or LIVE_CREDENTIALS_FILE)"
    )


def _tamper_jwt(token: str) -> str:
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        return "not-a-valid-jwt"
    sig = parts[2]
    last = "A" if sig[-1] != "A" else "B"
    return f"{parts[0]}.{parts[1]}.{sig[:-1]}{last}"


@case("LIVE-TOKEN", "health endpoint and unauthenticated/spoofed requests rejected (401)",
      "live-proxy", default=False, suite="live-token")
def live_health_and_unauth(ctx):
    base = ctx.env.proxy()
    h = lib.request("GET", base + "/health")
    ctx.eq(h.status, 200, "GET /health status")
    ctx.eq(h.json(), {"status": "ok"}, "GET /health body")

    spoof_only = lib.request(
        "POST",
        base + "/mcp",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-Verified-Sub": "intruder@example.test",
            "X-Verified-Client-Id": "forged-client",
            "X-Verified-Grant": "authorization_code",
            "X-Proxy-Secret": "forged-secret",
        },
        body=_DEFAULT_INIT,
    )
    ctx.eq(spoof_only.status, 401, "spoofed X-Verified-* without bearer rejected")

    bad = lib.request(
        "POST",
        base + "/mcp",
        headers={
            "Authorization": "Bearer not-a-jwt",
            "Content-Type": "application/json",
        },
        body=_DEFAULT_INIT,
    )
    ctx.eq(bad.status, 401, "malformed bearer rejected")


@case("LIVE-TOKEN", "valid live token accepted, spoofed X-Verified-* rewritten, tampered rejected",
      "live-proxy", default=False, suite="live-token")
def live_valid_token_and_spoof_rewrite(ctx):
    base = ctx.env.proxy()
    secrets: list[str] = []
    try:
        tok = _resolve_live_token(secrets)
        r = lib.request(
            "POST",
            base + "/mcp",
            headers={
                "Authorization": f"Bearer {tok}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "X-Verified-Sub": "intruder@example.test",
                "X-Verified-Client-Id": "forged-client",
                "X-Verified-Grant": "authorization_code",
                "X-Proxy-Secret": "forged-secret",
            },
            body=_DEFAULT_INIT,
        )
        ctx.check(r.status not in (401, 403), f"valid live token rejected with HTTP {r.status}")
        ctx.eq(r.status, 200, "valid live token POST /mcp status")

        # When pointed at an echo upstream (e.g. local test), verify headers were rewritten.
        try:
            body = json.loads(r.body)
        except ValueError:
            body = None
        if isinstance(body, dict) and isinstance(body.get("headers"), list):
            fwd = {k.lower(): v for k, v in body["headers"]}
            ctx.check(fwd.get("x-verified-sub") != "intruder@example.test", "spoofed x-verified-sub overwritten")
            ctx.check(fwd.get("x-verified-client-id") != "forged-client", "spoofed x-verified-client-id overwritten")
            ctx.check(fwd.get("x-proxy-secret") != "forged-secret", "spoofed x-proxy-secret overwritten")
            ctx.check("authorization" not in fwd, "authorization header stripped")

        tampered = _tamper_jwt(tok)
        secrets.append(tampered)
        tr = lib.request(
            "POST",
            base + "/mcp",
            headers={
                "Authorization": f"Bearer {tampered}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            body=_DEFAULT_INIT,
        )
        ctx.eq(tr.status, 401, "tampered live token rejected")
    except Exception as exc:
        raise exc.__class__(_redact(str(exc), secrets)) from None


@case("LIVE-TOKEN", "optional aud/sub/client_id mismatch tokens rejected (403)",
      "live-proxy", default=False, suite="live-token")
def live_claim_mismatches(ctx):
    base = ctx.env.proxy()
    secrets: list[str] = []
    probes: list[tuple[str, str]] = []
    try:
        for name, env_var in (
            ("wrong-aud", "LIVE_TOKEN_WRONG_AUD"),
            ("wrong-sub", "LIVE_TOKEN_WRONG_SUB"),
            ("wrong-client", "LIVE_TOKEN_WRONG_CLIENT"),
        ):
            val = os.environ.get(env_var, "").strip()
            if val:
                secrets.append(val)
                probes.append((name, val))

        token_url = os.environ.get("LIVE_TOKEN_URL", "").strip()
        if token_url:
            wrong_aud = os.environ.get("LIVE_WRONG_AUDIENCE", "").strip()
            cid = os.environ.get("LIVE_CLIENT_ID", "").strip()
            csec = os.environ.get("LIVE_CLIENT_SECRET", "").strip()
            creds_file = os.environ.get("LIVE_CREDENTIALS_FILE", "").strip()
            if creds_file and (not cid or not csec):
                fcid, fcsec = _read_credentials_file(creds_file)
                cid = cid or fcid
                csec = csec or fcsec
            if wrong_aud and cid and csec:
                st, tok = _fetch_client_credentials(token_url, cid, csec, wrong_aud, secrets)
                if st == 200 and tok:
                    probes.append(("fetched-wrong-aud", tok))

            wcid = os.environ.get("LIVE_WRONG_CLIENT_ID", "").strip()
            wcsec = os.environ.get("LIVE_WRONG_CLIENT_SECRET", "").strip()
            if wcid and wcsec:
                aud = os.environ.get("LIVE_AUDIENCE", "memory").strip()
                st, tok = _fetch_client_credentials(token_url, wcid, wcsec, aud, secrets)
                if st == 200 and tok:
                    probes.append(("fetched-wrong-client", tok))

        for label, tok in probes:
            r = lib.request(
                "POST",
                base + "/mcp",
                headers={
                    "Authorization": f"Bearer {tok}",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
                body=_DEFAULT_INIT,
            )
            ctx.eq(r.status, 403, f"{label} rejected with 403")
        ctx.check(True, f"mismatch probes evaluated={len(probes)}")
    except Exception as exc:
        raise exc.__class__(_redact(str(exc), secrets)) from None
