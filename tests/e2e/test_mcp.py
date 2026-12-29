from __future__ import annotations

from typing import Any

import httpx

MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
}


async def test_live_mcp_smoke_and_transport_guards(live_e2e_server: Any) -> None:
    async with live_e2e_server() as harness:
        headers = {**MCP_HEADERS, "Origin": harness.origin}
        async with httpx.AsyncClient(base_url=harness.origin, trust_env=False) as client:
            discover = await client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
            )
            initialize = await client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "e2e", "version": "1.0"},
                    },
                },
            )
            listed = await client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            )
            called = await client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "vibecheck_web_scan",
                        "arguments": {"repo_url": "https://github.com/octocat/Hello-World"},
                    },
                },
            )
            bad_origin = await client.post(
                "/mcp",
                headers={**MCP_HEADERS, "Origin": "https://evil.example"},
                json={"jsonrpc": "2.0", "id": 5, "method": "ping"},
            )
            oversized = await client.post(
                "/mcp",
                headers=headers,
                content=b"{" + (b"x" * 66_000) + b"}",
            )
            get = await client.get("/mcp")

    assert discover.status_code == 200
    assert discover.json()["result"]["protocolVersion"] == "2026-07-28"
    assert initialize.status_code == 200
    assert initialize.json()["result"]["protocolVersion"] == "2025-06-18"
    assert initialize.headers["access-control-allow-origin"] == harness.origin
    assert len(listed.json()["result"]["tools"]) == 4
    assert called.status_code == 200
    assert called.json()["result"]["isError"] is False
    assert len(called.json()["result"]["content"][0]["text"]) <= 32_000
    assert bad_origin.status_code == 403
    assert oversized.status_code == 413
    assert get.status_code == 405
