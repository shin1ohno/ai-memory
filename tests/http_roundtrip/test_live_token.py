#!/usr/bin/env python3
"""Unit and local-fake tests for profiles/rust.json and --suite live-token.

Uses only local fakes (FakeJWKS, FakeHydra, FakeUpstream) and never touches
any live service or live token.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import cases_live_token  # noqa: E402
import lib  # noqa: E402
import run as rt_run  # noqa: E402
from common import ALLOWED_CLIENT_IDS, ISSUER, MIRROR_SECRET, OPERATOR, PROXY_SECRET, token_claims  # noqa: E402
from fakes import FakeHydra, FakeJWKS, FakeUpstream  # noqa: E402
from rsa_jwt import RsaKey, mint  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(cond), detail))
    status = "PASS" if cond else "FAIL"
    suffix = f" ({detail})" if detail and not cond else ""
    print(f"{status}  {name}{suffix}")


def test_rust_profile_shape() -> None:
    path = os.path.join(HERE, "profiles", "rust.json")
    with open(path, encoding="utf-8") as fh:
        prof = json.load(fh)
    check("rust_profile: name is rust", prof.get("name") == "rust")
    proxy = prof.get("proxy", {})
    argv = proxy.get("argv", [])
    check(
        "rust_profile: proxy argv targets ai-memory-auth-proxy",
        len(argv) == 1 and argv[0].endswith("/rust/target/debug/ai-memory-auth-proxy"),
        repr(argv),
    )
    check("rust_profile: proxy env has PORT={port}", proxy.get("env", {}).get("PORT") == "{port}")
    check("rust_profile: proxy cwd is {repo}", proxy.get("cwd") == "{repo}")


def test_suite_filtering() -> None:
    cases = rt_run.load_cases()
    default_cases = rt_run.filter_cases(cases)
    check(
        "filter: default excludes live-token",
        all(c.get("suite") != "live-token" for c in default_cases) and len(default_cases) > 0,
    )
    http_jwt = rt_run.filter_cases(cases, suite="http,jwt")
    check(
        "filter: --suite http,jwt selects only C-HTTP and C-JWT",
        len(http_jwt) > 0 and all(c["id"].startswith(("C-HTTP", "C-JWT")) for c in http_jwt),
    )
    live = rt_run.filter_cases(cases, suite="live-token")
    check(
        "filter: --suite live-token selects only LIVE-TOKEN",
        len(live) == 3 and all(c["id"] == "LIVE-TOKEN" for c in live),
        f"count={len(live)}",
    )
    try:
        rt_run.filter_cases(cases, suite="nonexistent-suite")
        check("filter: unknown suite raises ValueError", False, "did not raise")
    except ValueError:
        check("filter: unknown suite raises ValueError", True)


def test_secret_redaction() -> None:
    secret_val = "super-secret-token-value-12345"
    redacted = cases_live_token._redact(f"error with {secret_val} in body", [secret_val])
    check("redact: secret removed from message", secret_val not in redacted and "<redacted>" in redacted)


def test_live_token_against_local_proxy() -> None:
    rust_bin = os.path.join(REPO, "rust", "target", "debug", "ai-memory-auth-proxy")
    if not os.path.exists(rust_bin):
        check("live_token_e2e: rust proxy binary built", False, f"missing {rust_bin}")
        return

    log_dir = tempfile.mkdtemp(prefix="test-live-token-")
    key = RsaKey("k1")
    jwks = FakeJWKS([key])
    upstream = FakeUpstream()
    hydra = FakeHydra(key, ISSUER, {"memory-mirror": MIRROR_SECRET})
    port = lib.free_port()
    proxy_proc = None
    try:
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR") if k in os.environ}
        env.update({
            "PORT": str(port),
            "OIDC_ISSUER": ISSUER,
            "OIDC_JWKS_URL": f"{jwks.url}/.well-known/jwks.json",
            "UPSTREAM_URL": upstream.url + "/memory",
            "PATH_PREFIX": "/memory",
            "MEMORY_AUDIENCES": "https://issuer.example.test/memory,memory",
            "ALLOWED_SUBS": OPERATOR,
            "ALLOWED_CLIENT_IDS": ALLOWED_CLIENT_IDS,
            "PROXY_SHARED_SECRET": PROXY_SECRET,
            "OTEL_SDK_DISABLED": "true",
        })
        proxy_proc = lib.Proc("rust-proxy", [rust_bin], REPO, env, log_dir)
        started = lib.wait_port(port, 30, proxy_proc.p)
        check("live_token_e2e: local rust proxy started", started)
        if not started:
            return

        proxy_url = f"http://127.0.0.1:{port}"
        creds_path = os.path.join(log_dir, "creds.env")
        with open(creds_path, "w", encoding="utf-8") as fh:
            fh.write(f"MEMORY_MIRROR_CLIENT_ID=memory-mirror\nMEMORY_MIRROR_CLIENT_SECRET={MIRROR_SECRET}\n")
        os.chmod(creds_path, 0o600)

        wrong_aud_tok = mint(token_claims("memory-mirror", "memory-mirror", aud=["other-aud"]), key)
        wrong_sub_tok = mint(token_claims("intruder@example.test", "claude-connector"), key)
        wrong_client_tok = mint(token_claims("stranger-client", "stranger-client", aud=["memory"]), key)

        run_env = dict(os.environ)
        run_env.update({
            "LIVE_TOKEN_URL": f"{hydra.url}/oauth2/token",
            "LIVE_CREDENTIALS_FILE": creds_path,
            "LIVE_AUDIENCE": "memory",
            "LIVE_TOKEN_WRONG_AUD": wrong_aud_tok,
            "LIVE_TOKEN_WRONG_SUB": wrong_sub_tok,
            "LIVE_TOKEN_WRONG_CLIENT": wrong_client_tok,
        })
        res = subprocess.run(
            [sys.executable, os.path.join(HERE, "run.py"), "--proxy-url", proxy_url, "--suite", "live-token"],
            env=run_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        check(
            "live_token_e2e: run.py --proxy-url --suite live-token passes",
            res.returncode == 0 and "---- pass=3 fail=0" in res.stdout,
            res.stdout + "\n" + res.stderr,
        )
        check(
            "live_token_e2e: no secret leaked in output",
            MIRROR_SECRET not in res.stdout and MIRROR_SECRET not in res.stderr,
        )
    finally:
        if proxy_proc is not None:
            proxy_proc.stop()
        hydra.close()
        upstream.close()
        jwks.close()
        shutil.rmtree(log_dir, ignore_errors=True)


def main() -> int:
    test_rust_profile_shape()
    test_suite_filtering()
    test_secret_redaction()
    test_live_token_against_local_proxy()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = sum(1 for _, ok, _ in RESULTS if not ok)
    print(f"---- pass={passed} fail={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
