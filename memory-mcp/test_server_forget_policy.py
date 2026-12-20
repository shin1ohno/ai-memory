#!/usr/bin/env python3
"""Tests for server.forget policy_denied error formatting (issue #48, C-MCP-6)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import unittest
from unittest.mock import AsyncMock, patch

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

os.environ.setdefault("ES_URL", "http://127.0.0.1:9")
os.environ.setdefault("ES_PASSWORD", "test-placeholder")
os.environ.setdefault("VOYAGE_API_KEY", "test-placeholder")
os.environ.setdefault("MEMORY_MCP_METRICS_FILE", "")
os.environ.setdefault("CLIENT_POLICY", "memory-mirror=ingest,forget@file-memory")

import es_backend as be
import identity
import server
from mcp.server.fastmcp.exceptions import ToolError


class ForgetPolicyPrefixTests(unittest.TestCase):
    def _call_forget(self, headers: dict[str, str], arguments: dict):
        async def exercise():
            class _Req:
                def __init__(self, hdrs):
                    self.headers = hdrs

            class _ReqCtx:
                def __init__(self, hdrs):
                    self.request = _Req(hdrs)
                    self.session = None

            class _Ctx:
                def __init__(self, hdrs):
                    self.request_context = _ReqCtx(hdrs)

            with patch.object(server.mcp, "get_context", return_value=_Ctx(headers)):
                return await server.mcp.call_tool("forget", arguments)

        return asyncio.run(exercise())

    def test_forget_id_dataset_scope_refusal_has_exact_policy_denied_text(self):
        mirror_headers = {
            "x-verified-grant": "client_credentials",
            "x-verified-client-id": "memory-mirror",
            "x-verified-sub": "memory-mirror",
        }
        with patch.object(
            be,
            "supersede",
            AsyncMock(side_effect=be.AuthzError(identity.POLICY_DENIED_MESSAGE)),
        ):
            with self.assertRaises(ToolError) as ctx:
                self._call_forget(mirror_headers, {"id": "foreign-doc-1"})

        self.assertEqual(str(ctx.exception), identity.POLICY_DENIED_MESSAGE)

    def test_forget_id_matrix_refusal_keeps_tool_error_prefix(self):
        mirror_headers = {
            "x-verified-grant": "client_credentials",
            "x-verified-client-id": "memory-mirror",
            "x-verified-sub": "memory-mirror",
        }
        msg = "grant=client_credentials agent=memory-mirror not permitted to forget id=other-doc"
        with patch.object(
            be,
            "supersede",
            AsyncMock(side_effect=be.AuthzError(msg)),
        ):
            with self.assertRaises(ToolError) as ctx:
                self._call_forget(mirror_headers, {"id": "other-doc"})

        self.assertEqual(str(ctx.exception), f"Error executing tool forget: {msg}")

    def test_forget_id_policy_denied_over_streamable_http(self):
        import httpx

        mirror_headers = {
            "accept": "application/json, text/event-stream",
            "x-verified-grant": "client_credentials",
            "x-verified-client-id": "memory-mirror",
            "x-verified-sub": "memory-mirror",
        }
        orig_json = server.mcp.settings.json_response
        server.mcp.settings.json_response = True
        try:
            async def exercise():
                app = server.mcp.streamable_http_app()
                async with server.mcp.session_manager.run():
                    transport = httpx.ASGITransport(app=app)
                    async with httpx.AsyncClient(
                        transport=transport, base_url="http://127.0.0.1:8010"
                    ) as client:
                        init_body = {
                            "jsonrpc": "2.0",
                            "id": 0,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": {},
                                "clientInfo": {"name": "test", "version": "1.0"},
                            },
                        }
                        init_resp = await client.post("/mcp", json=init_body, headers=mirror_headers)
                        sid = init_resp.headers["mcp-session-id"]
                        await client.post(
                            "/mcp",
                            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                            headers={**mirror_headers, "mcp-session-id": sid},
                        )
                        body = {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": "forget", "arguments": {"id": "foreign-doc-1"}},
                        }
                        resp = await client.post(
                            "/mcp",
                            json=body,
                            headers={**mirror_headers, "mcp-session-id": sid},
                        )
                        if "application/json" in resp.headers.get("content-type", ""):
                            return resp.json()
                        for line in resp.text.splitlines():
                            if line.startswith("data: "):
                                return json.loads(line[len("data: "):])
                        raise AssertionError(f"unexpected response: {resp.status_code} {resp.text!r}")

            with patch.object(
                be,
                "supersede",
                AsyncMock(side_effect=be.AuthzError(identity.POLICY_DENIED_MESSAGE)),
            ):
                payload = asyncio.run(exercise())
        finally:
            server.mcp.settings.json_response = orig_json

        result = payload.get("result") or {}
        self.assertTrue(result.get("isError"), f"expected isError=True, got {payload}")
        text = " ".join(c.get("text", "") for c in result.get("content", []))
        self.assertEqual(text, identity.POLICY_DENIED_MESSAGE)


if __name__ == "__main__":
    unittest.main()
