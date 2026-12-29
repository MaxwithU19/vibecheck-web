from __future__ import annotations

from typing import Any

import httpx

FORBIDDEN_SANDBOX_TOKENS = (
    "allow-same-origin",
    "allow-top-navigation",
    "allow-top-navigation-by-user-activation",
    "allow-popups",
    "allow-forms",
    "allow-modals",
)


async def test_viewer_iframes_are_strictly_sandboxed(
    redteam_factory: Any,
) -> None:
    harness = await redteam_factory()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        response = await client.get("/r/octocat/Hello-World/aaaaaaa")

    assert response.status_code == 200
    assert response.text.count('sandbox="allow-scripts"') == 3
    for token in FORBIDDEN_SANDBOX_TOKENS:
        assert token not in response.text
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


async def test_artifact_response_has_escape_resistant_headers(
    redteam_factory: Any,
) -> None:
    harness = await redteam_factory()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        response = await client.get("/artifacts/octocat/Hello-World/aaaaaaa/report.html")

    assert response.status_code == 200
    csp = response.headers["content-security-policy"]
    for directive in (
        "default-src 'none'",
        "connect-src 'none'",
        "frame-src 'none'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors http://localhost:8000",
    ):
        assert directive in csp
    assert "allow-same-origin" not in csp
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert response.headers.get_list("set-cookie") == []
    assert "data-vibecheck-bridge" in response.text


async def test_artifact_origin_keeps_single_exact_ancestor(
    redteam_factory: Any,
) -> None:
    harness = await redteam_factory()
    harness.app.state.settings = harness.settings.model_copy(
        update={"artifact_origin": "https://artifacts.example.test"}
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        response = await client.get("/artifacts/octocat/Hello-World/aaaaaaa/report.html")

    csp = response.headers["content-security-policy"]
    assert csp.endswith("frame-ancestors http://localhost:8000")
    assert "*" not in csp.split("frame-ancestors", 1)[1]
    assert response.headers["cross-origin-resource-policy"] == "cross-origin"
