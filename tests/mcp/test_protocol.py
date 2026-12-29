from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from helpers import FakeLimiter, make_app

from app.config import Settings
from app.security.rate_limit import RateLimitDecision

MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
}

EXPECTED_TOOLS = [
    {
        "name": "vibecheck_web_scan",
        "description": (
            "Scan a public GitHub repository for security, quality, and readiness findings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 25},
                "min_severity": {
                    "type": ["string", "null"],
                    "enum": [None, "fix_now", "fix_soon", "minor"],
                    "default": None,
                },
                "summary_only": {"type": "boolean", "default": False},
            },
            "required": ["repo_url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vibecheck_web_map",
        "description": "Return a bounded architecture graph for a public GitHub repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
                "detail": {
                    "type": "string",
                    "enum": ["clustered", "full"],
                    "default": "clustered",
                },
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": 200, "default": 60},
            },
            "required": ["repo_url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vibecheck_web_brief",
        "description": ("Return a deterministic engineering brief for a public GitHub repository."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
                "mode": {
                    "type": "string",
                    "enum": ["overview", "interview", "review"],
                    "default": "overview",
                },
                "max_questions": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 30,
                    "default": 10,
                },
            },
            "required": ["repo_url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vibecheck_web_trace_flow",
        "description": ("Trace one graph node, file, route, or label in a public repository."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
                "target": {"type": "string", "minLength": 1, "maxLength": 512},
            },
            "required": ["repo_url", "target"],
            "additionalProperties": False,
        },
    },
]


def client_for(settings: Settings, limiter: object | None = None) -> TestClient:
    return TestClient(make_app(settings, limiter=limiter or FakeLimiter()))


def test_initialize_2025_contract(settings: Settings) -> None:
    client = client_for(settings)

    response = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "example", "version": "1.0"},
            },
        },
    )

    assert response.status_code == 200
    assert response.json() == {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "vibecheck-web", "version": "1.0.0"},
            "instructions": (
                "Scan public GitHub repositories with VibeCheck. Results are read-only and "
                "bounded to 32000 characters."
            ),
        },
    }
    assert "mcp-session-id" not in response.headers
    assert "set-cookie" not in response.headers
    assert response.headers["cache-control"] == "no-store"


def test_server_discover_2026_contract(settings: Settings) -> None:
    client = client_for(settings)

    response = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "server/discover",
            "params": {},
        },
    )

    assert response.status_code == 200
    assert response.json()["result"] == {
        "protocolVersion": "2026-07-28",
        "supportedProtocolVersions": ["2025-06-18", "2026-07-28"],
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {"name": "vibecheck-web", "version": "1.0.0"},
        "instructions": (
            "Scan public GitHub repositories with VibeCheck. Results are read-only and "
            "bounded to 32000 characters."
        ),
    }


def test_tools_list_matches_frozen_schemas(settings: Settings) -> None:
    client = client_for(settings)

    response = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
    )

    assert response.status_code == 200
    assert response.json()["result"]["tools"] == EXPECTED_TOOLS
    assert all(
        schema["inputSchema"]["additionalProperties"] is False
        for schema in response.json()["result"]["tools"]
    )


def test_ping_and_notification(settings: Settings) -> None:
    client = client_for(settings)

    ping = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": "p", "method": "ping"},
    )
    notification = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )

    assert ping.status_code == 200
    assert ping.json() == {"jsonrpc": "2.0", "id": "p", "result": {}}
    assert notification.status_code == 202
    assert notification.content == b""


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"jsonrpc": "1.0", "id": 1, "method": "ping"}, -32600),
        ({"id": 1, "method": "ping"}, -32600),
        ({"jsonrpc": "2.0", "id": {}, "method": "ping"}, -32600),
        ({"jsonrpc": "2.0", "id": 1, "method": 4}, -32600),
    ],
)
def test_invalid_request_errors(
    settings: Settings,
    body: dict[str, object],
    code: int,
) -> None:
    client = client_for(settings)

    response = client.post("/mcp", headers=MCP_HEADERS, json=body)

    assert response.status_code == 400
    assert response.json()["error"]["code"] == code


def test_parse_batch_and_method_error_codes(settings: Settings) -> None:
    client = client_for(settings)

    malformed = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        content=b"{not json",
    )
    batch = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        content=json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]).encode(),
    )
    unknown = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": 5, "method": "unknown/method"},
    )

    assert malformed.status_code == 400
    assert malformed.json()["error"]["code"] == -32700
    assert batch.status_code == 400
    assert batch.json()["error"]["code"] == -32600
    assert unknown.status_code == 200
    assert unknown.json()["error"]["code"] == -32601


def test_invalid_initialize_version_and_discover_params(settings: Settings) -> None:
    client = client_for(settings)

    wrong_version = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05"},
        },
    )
    extra_discover = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "server/discover",
            "params": {"cursor": "next"},
        },
    )

    assert wrong_version.json()["error"]["code"] == -32602
    assert extra_discover.json()["error"]["code"] == -32602


@pytest.mark.parametrize(
    "origin",
    ["https://evil.test", "null", "http://localhost:8000.evil.test"],
)
def test_origin_mismatch_is_403(settings: Settings, origin: str) -> None:
    client = client_for(settings)

    response = client.post(
        "/mcp",
        headers={**MCP_HEADERS, "Origin": origin},
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )

    assert response.status_code == 403
    assert "access-control-allow-origin" not in response.headers


def test_absent_origin_allowed_and_allowed_origin_gets_cors(settings: Settings) -> None:
    client = client_for(settings)

    cli = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )
    browser = client.post(
        "/mcp",
        headers={**MCP_HEADERS, "Origin": "http://localhost:8000"},
        json={"jsonrpc": "2.0", "id": 2, "method": "ping"},
    )

    assert cli.status_code == 200
    assert "access-control-allow-origin" not in cli.headers
    assert browser.status_code == 200
    assert browser.headers["access-control-allow-origin"] == "http://localhost:8000"
    assert "Origin" in browser.headers["vary"]
    assert "access-control-allow-credentials" not in browser.headers


def test_options_and_wrong_methods(settings: Settings) -> None:
    client = client_for(settings)

    options = client.options(
        "/mcp",
        headers={"Origin": "http://localhost:8000", "Access-Control-Request-Method": "POST"},
    )
    missing_origin = client.options("/mcp")
    get = client.get("/mcp")
    delete = client.delete("/mcp")

    assert options.status_code == 204
    assert options.headers["access-control-allow-origin"] == "http://localhost:8000"
    assert "POST" in options.headers["access-control-allow-methods"]
    assert "OPTIONS" in options.headers["access-control-allow-methods"]
    assert missing_origin.status_code == 403
    assert get.status_code == 405
    assert get.headers["allow"] == "POST, OPTIONS"
    assert delete.status_code == 405
    assert delete.headers["allow"] == "POST, OPTIONS"


def test_transport_content_type_accept_and_body_limit(settings: Settings) -> None:
    client = client_for(settings)

    bad_type = client.post(
        "/mcp",
        content=b"{}",
        headers={"Content-Type": "text/plain", "Accept": "application/json"},
    )
    bad_accept = client.post(
        "/mcp",
        content=b"{}",
        headers={"Content-Type": "application/json", "Accept": "text/html"},
    )
    too_large = client.post(
        "/mcp",
        content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "pad": "x" * 66_000}),
        headers=MCP_HEADERS,
    )

    assert bad_type.status_code == 415
    assert bad_accept.status_code == 406
    assert too_large.status_code == 413
    assert too_large.json()["error"]["code"] == "MCP_BODY_TOO_LARGE"


def test_rate_limit_returns_429_and_retry_after(settings: Settings) -> None:
    limiter = FakeLimiter(RateLimitDecision(False, 0, 17))
    client = client_for(settings, limiter)

    response = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )

    assert response.status_code == 429
    assert response.headers["retry-after"] == "17"
    assert response.json()["error"]["code"] == "RATE_LIMITED"


def test_rate_limiter_receives_a_hex_ip_hash(settings: Settings) -> None:
    limiter = FakeLimiter()
    client = client_for(settings, limiter)

    response = client.post(
        "/mcp",
        headers={**MCP_HEADERS, "X-Forwarded-For": "203.0.113.10"},
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )

    assert response.status_code == 200
    assert len(limiter.ip_hashes) == 1
    assert len(limiter.ip_hashes[0]) == 64
    assert all(character in "0123456789abcdef" for character in limiter.ip_hashes[0])
    assert "203.0.113.10" not in limiter.ip_hashes[0]


def test_tools_call_unknown_and_invalid_args_are_tool_errors(settings: Settings) -> None:
    client = client_for(settings)

    unknown = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "not_a_tool", "arguments": {}},
        },
    )
    invalid = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_web_scan",
                "arguments": {"repo_url": "https://github.com/octocat/Hello-World", "extra": 1},
            },
        },
    )

    assert unknown.status_code == 200
    assert unknown.json()["result"]["isError"] is True
    assert unknown.json()["result"]["structuredContent"]["error"]["code"] == "UNKNOWN_TOOL"
    assert invalid.status_code == 200
    assert invalid.json()["result"]["isError"] is True
    assert invalid.json()["result"]["structuredContent"]["error"]["code"] == "INVALID_ARGUMENTS"


def test_tools_call_requires_string_name(settings: Settings) -> None:
    client = client_for(settings)

    response = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"arguments": {}}},
    )

    assert response.status_code == 200
    assert response.json()["error"]["code"] == -32602


def test_internal_error_uses_32603_without_leaking_exception(
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.mcp.protocol as protocol

    async def explode(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("secret-canary")

    monkeypatch.setattr(protocol, "execute_tool", explode)
    client = client_for(settings)

    response = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "vibecheck_web_scan", "arguments": {}},
        },
    )

    assert response.status_code == 200
    assert response.json()["error"]["code"] == -32603
    assert "secret-canary" not in response.text
