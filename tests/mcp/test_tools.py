from __future__ import annotations

import json

from fastapi.testclient import TestClient
from helpers import (
    JOB_ID,
    REPO_URL,
    FakeIntake,
    FakeLimiter,
    FakePreflight,
    default_artifacts,
    make_app,
    make_store,
)

from app.config import Settings
from app.errors import AppError
from app.mcp.tools import McpContext, execute_tool


class EmptyStore:
    async def get_artifact(self, *_args: object, **_kwargs: object) -> None:
        return None


def make_context(
    settings: Settings,
    store: object,
    preflight: object,
    intake: object,
    *,
    wait_seconds: float = 0.01,
) -> McpContext:
    return McpContext(
        settings=settings,
        artifact_store=store,
        preflight=preflight,
        scan_intake=intake,
        ip_hash="a" * 64,
        wait_seconds=wait_seconds,
    )


async def test_cached_scan_never_calls_intake_and_projects_findings(
    settings: Settings,
) -> None:
    store = await make_store(settings)
    preflight = FakePreflight()
    intake = FakeIntake()
    context = make_context(settings, store, preflight, intake)

    result = await execute_tool(
        "vibecheck_web_scan",
        {
            "repo_url": REPO_URL,
            "limit": 1,
            "min_severity": "fix_soon",
            "summary_only": False,
        },
        context,
    )

    payload = result.structured_content
    assert result.is_error is False
    assert payload["state"] == "complete"
    assert payload["repo"]["short_sha"] == "aaaaaaa"
    assert payload["job_id"] == str(JOB_ID)
    assert payload["result_url"] == "/r/octocat/Hello-World/aaaaaaa"
    assert [finding["id"] for finding in payload["data"]["findings"]] == ["f1"]
    assert payload["data"]["pagination"] == {
        "total": 3,
        "matching": 2,
        "returned": 1,
        "limit": 1,
        "min_severity": "fix_soon",
        "summary_only": False,
        "has_more": True,
    }
    assert intake.calls == 0
    assert preflight.calls == 1
    assert json.loads(result.content[0].text) == payload


async def test_scan_summary_only_hides_findings(settings: Settings) -> None:
    store = await make_store(settings)
    context = make_context(
        settings,
        store,
        FakePreflight(),
        FakeIntake(),
        wait_seconds=0.01,
    )

    result = await execute_tool(
        "vibecheck_web_scan",
        {"repo_url": REPO_URL, "summary_only": True},
        context,
    )

    data = result.structured_content["data"]
    assert "findings" not in data
    assert data["pagination"]["returned"] == 0
    assert data["pagination"]["summary_only"] is True


async def test_map_brief_and_trace_projections(settings: Settings) -> None:
    store = await make_store(settings)
    context = make_context(settings, store, FakePreflight(), FakeIntake())

    graph = await execute_tool(
        "vibecheck_web_map",
        {"repo_url": REPO_URL, "detail": "full", "max_nodes": 2},
        context,
    )
    brief = await execute_tool(
        "vibecheck_web_brief",
        {"repo_url": REPO_URL, "mode": "review", "max_questions": 2},
        context,
    )

    graph_data = graph.structured_content["data"]
    assert len(graph_data["nodes"]) == 2
    assert graph_data["pagination"]["total_nodes"] == 3
    assert graph_data["pagination"]["returned_nodes"] == 2

    brief_data = brief.structured_content["data"]
    assert brief_data["mode"] == "review"
    assert len(brief_data["questions"]) == 2
    assert brief_data["reading_tour"][0]["file"] == "app.py"


async def test_trace_resolution_order_and_neighbors(settings: Settings) -> None:
    store = await make_store(settings)
    context = make_context(settings, store, FakePreflight(), FakeIntake())

    by_node = await execute_tool(
        "vibecheck_web_trace_flow",
        {"repo_url": REPO_URL, "target": "node-service"},
        context,
    )
    by_file = await execute_tool(
        "vibecheck_web_trace_flow",
        {"repo_url": REPO_URL, "target": "./app/routes/users.py"},
        context,
    )
    by_route = await execute_tool(
        "vibecheck_web_trace_flow",
        {"repo_url": REPO_URL, "target": "/api/users"},
        context,
    )
    by_substring = await execute_tool(
        "vibecheck_web_trace_flow",
        {"repo_url": REPO_URL, "target": "LOAD_US"},
        context,
    )

    node_data = by_node.structured_content["data"]
    assert node_data["match"]["kind"] == "node"
    assert node_data["node"]["id"] == "node-service"
    assert node_data["upstream"][0]["id"] == "node-route"
    assert node_data["downstream"][0]["id"] == "node-db"
    assert [edge["id"] for edge in node_data["edges"]] == ["e1", "e2"]

    assert by_file.structured_content["data"]["match"]["kind"] == "file"
    assert by_file.structured_content["data"]["node"]["id"] == "node-route"
    assert by_route.structured_content["data"]["match"]["kind"] == "route"
    assert by_route.structured_content["data"]["flows"][0]["id"] == "flow-users"
    assert by_substring.structured_content["data"]["match"]["kind"] == "substring"
    assert by_substring.structured_content["data"]["node"]["id"] == "node-service"


async def test_uncached_tool_returns_in_progress_after_bounded_wait(
    settings: Settings,
) -> None:
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    context = McpContext(
        settings=settings,
        artifact_store=EmptyStore(),
        preflight=FakePreflight(),
        scan_intake=FakeIntake(),
        ip_hash="a" * 64,
        wait_seconds=0.01,
        sleep=fake_sleep,
    )

    result = await execute_tool(
        "vibecheck_web_scan",
        {"repo_url": REPO_URL},
        context,
    )

    payload = result.structured_content
    assert result.is_error is False
    assert payload["state"] == "in_progress"
    assert payload["data"] == {}
    assert payload["incomplete"] is True
    assert payload["truncated"] is False
    assert payload["job_id"] == str(JOB_ID)
    assert payload["result_url"] == "/r/octocat/Hello-World/aaaaaaa"
    assert payload["events_url"] == f"/api/jobs/{JOB_ID}/events"
    assert len(sleeps) <= 2
    assert all(0 < delay <= 0.25 for delay in sleeps)


async def test_tool_argument_and_repository_errors(settings: Settings) -> None:
    store = await make_store(settings)
    context = make_context(settings, store, FakePreflight(), FakeIntake())

    invalid_args = await execute_tool(
        "vibecheck_web_scan",
        {"repo_url": REPO_URL, "limit": 999},
        context,
    )
    invalid_repo = await execute_tool(
        "vibecheck_web_scan",
        {"repo_url": "https://example.com/octocat/Hello-World"},
        context,
    )

    assert invalid_args.is_error is True
    assert invalid_args.structured_content["error"]["code"] == "INVALID_ARGUMENTS"
    assert invalid_repo.is_error is True
    assert invalid_repo.structured_content["error"]["code"] == "INVALID_REPO_URL"


async def test_preflight_failure_becomes_fixed_tool_error(settings: Settings) -> None:
    context = make_context(
        settings,
        EmptyStore(),
        FakePreflight(error=AppError("REPO_UNAVAILABLE", "Repository is unavailable.", 400)),
        FakeIntake(),
    )

    result = await execute_tool(
        "vibecheck_web_map",
        {"repo_url": REPO_URL},
        context,
    )

    assert result.is_error is True
    assert result.structured_content == {
        "error": {"code": "REPO_UNAVAILABLE", "message": "Repository is unavailable."}
    }


def test_mcp_http_tools_call_uses_cached_projection(settings: Settings) -> None:
    import asyncio

    store = asyncio.run(make_store(settings))
    app = make_app(
        settings,
        store=store,
        preflight=FakePreflight(),
        intake=FakeIntake(),
        limiter=FakeLimiter(),
    )
    client = TestClient(app)

    response = client.post(
        "/mcp",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        json={
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_web_brief",
                "arguments": {"repo_url": REPO_URL, "max_questions": 1},
            },
        },
    )

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["isError"] is False
    payload = result["structuredContent"]
    assert payload["state"] == "complete"
    assert len(payload["data"]["questions"]) == 1
    assert json.loads(result["content"][0]["text"]) == payload


async def test_large_cached_scan_is_budgeted_end_to_end(settings: Settings) -> None:
    import hashlib

    scan = {
        "schema_version": "2.0",
        "findings": [
            {
                "id": f"f{index}",
                "severity": "fix_now",
                "title": "Large finding",
                "snippet": "".join(
                    hashlib.sha256(f"{index}:{block}".encode()).hexdigest()
                    for block in range(80)
                )[:5_000],
            }
            for index in range(100)
        ],
    }
    store = await make_store(
        settings,
        artifacts=default_artifacts(scan=scan),
    )
    context = make_context(settings, store, FakePreflight(), FakeIntake())

    result = await execute_tool("vibecheck_web_scan", {"repo_url": REPO_URL}, context)

    text = result.content[0].text
    assert len(text) <= 32_000
    assert result.structured_content["truncated"] is True
    assert result.structured_content["incomplete"] is True
    assert result.structured_content["data"]["pagination"]["total"] == 100
    assert json.loads(text) == result.structured_content
