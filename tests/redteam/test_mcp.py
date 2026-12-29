from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx

from app.models import ArtifactKind

MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
}


async def test_mcp_transport_hardening_origin_body_json_and_methods(
    redteam_factory: Any,
) -> None:
    harness = await redteam_factory()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        bad_origin = await client.post(
            "/mcp",
            headers={**MCP_HEADERS, "Origin": "https://evil.example"},
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        oversized = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            content=b"{" + (b"x" * 66_000) + b"}",
        )
        malformed = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            content=b"{not-json",
        )
        get = await client.get("/mcp")
        delete = await client.delete("/mcp")

    assert bad_origin.status_code == 403
    assert bad_origin.json()["error"]["code"] == "ORIGIN_FORBIDDEN"
    assert "access-control-allow-origin" not in bad_origin.headers
    assert oversized.status_code == 413
    assert oversized.json()["error"]["code"] == "MCP_BODY_TOO_LARGE"
    assert malformed.status_code == 400
    assert malformed.json()["error"]["code"] == -32700
    assert get.status_code == 405
    assert delete.status_code == 405
    assert get.headers["allow"] == "POST, OPTIONS"
    assert delete.headers["allow"] == "POST, OPTIONS"


async def test_mcp_required_methods_and_tool_budget(
    redteam_factory: Any,
) -> None:
    harness = await redteam_factory()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        discover = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            json={"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
        )
        initialize = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "redteam", "version": "1.0"},
                },
            },
        )
        listed = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        )
        called = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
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

    assert discover.status_code == 200
    assert discover.json()["result"]["protocolVersion"] == "2026-07-28"
    assert initialize.status_code == 200
    assert initialize.json()["result"]["protocolVersion"] == "2025-06-18"
    tools = listed.json()["result"]["tools"]
    assert [tool["name"] for tool in tools] == [
        "vibecheck_web_scan",
        "vibecheck_web_map",
        "vibecheck_web_brief",
        "vibecheck_web_trace_flow",
    ]
    assert all(tool["inputSchema"]["additionalProperties"] is False for tool in tools)

    assert called.status_code == 200
    result = called.json()["result"]
    assert result["isError"] is False
    text = result["content"][0]["text"]
    assert len(text) <= 32_000
    assert json.loads(text) == result["structuredContent"]
    assert result["structuredContent"]["state"] == "complete"
    assert "mcp-session-id" not in called.headers
    assert called.headers.get_list("set-cookie") == []


async def test_oversized_mcp_scan_is_trimmed_to_budget(
    redteam_factory: Any,
    redteam_artifacts: dict[ArtifactKind, bytes],
) -> None:
    artifacts = dict(redteam_artifacts)
    findings = [
        {
            "id": f"finding-{index}",
            "severity": "fix_now",
            "title": "Oversized red-team finding",
            "snippet": "".join(
                hashlib.sha256(f"{index}:{block}".encode()).hexdigest() for block in range(80)
            )[:5_000],
        }
        for index in range(100)
    ]
    artifacts[ArtifactKind.SCAN_JSON] = json.dumps(
        {"schema_version": "2.0", "findings": findings}
    ).encode("utf-8")
    harness = await redteam_factory(artifacts=artifacts)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        response = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            json={
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "vibecheck_web_scan",
                    "arguments": {
                        "repo_url": "https://github.com/octocat/Hello-World",
                        "limit": 200,
                    },
                },
            },
        )

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["isError"] is False
    text = result["content"][0]["text"]
    assert len(text) <= 32_000
    assert result["structuredContent"]["incomplete"] is True
    assert result["structuredContent"]["truncated"] is True
    assert json.loads(text) == result["structuredContent"]
