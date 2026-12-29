from __future__ import annotations

import re
from typing import Any

import httpx
import pytest

from app.errors import AppError
from app.github import GitHubPreflightError
from app.models import ScanIntakeResult, ScanJobStatus

CLIENT_BASE_URL = "http://localhost:8000"
PRIMARY_CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


def _client(harness: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url=CLIENT_BASE_URL,
    )


async def test_landing_has_accessible_url_form_theme_control_and_three_demos(
    ui_factory: Any,
) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        response = await client.get("/")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-security-policy"] == PRIMARY_CSP
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"

    html = response.text
    assert '<label for="repo-url">' in html
    assert 'id="repo-url"' in html
    assert 'name="url"' in html
    assert 'type="url"' in html
    assert 'action="/api/scans"' in html
    assert 'method="post"' in html
    assert "data-theme-toggle" in html
    assert "data-trust-strip" in html
    assert html.count("data-demo-repo") == 3
    for demo in ("octocat/Hello-World", "pallets/flask", "fastapi/fastapi"):
        assert f'href="/{demo}"' in html

    asset_urls = re.findall(
        r'<(?:script|link)[^>]+(?:src|href)="([^"]+)"',
        html,
    )
    assert asset_urls
    assert all(url.startswith("/static/") for url in asset_urls)


@pytest.mark.parametrize("reserved", ["api", "badge", "mcp", "jobs", "artifacts"])
async def test_reserved_owner_paths_do_not_reach_url_swap(
    ui_factory: Any,
    reserved: str,
) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        response = await client.get(f"/{reserved}/not-a-real-route")

    assert response.status_code == 404
    assert harness.preflight.calls == []


async def test_url_swap_cached_scan_redirects_302(ui_factory: Any) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        response = await client.get("/octocat/Hello-World", follow_redirects=False)

    assert response.status_code == 302
    assert response.headers["location"] == "/r/octocat/Hello-World/aaaaaaa"
    assert response.headers["cache-control"] == "no-store"
    assert harness.preflight.calls == [("octocat", "Hello-World")]
    assert len(harness.intake.calls) == 1
    assert len(harness.intake.calls[0][1]) == 64


async def test_url_swap_fresh_and_coalesced_scans_redirect_to_progress(
    ui_factory: Any,
) -> None:
    harness = await ui_factory()
    for disposition in ("queued", "coalesced"):
        harness.intake.result = ScanIntakeResult(
            disposition=disposition,
            job=harness.progress_job,
            result_url="/r/octocat/Hello-World/aaaaaaa",
        )
        async with _client(harness) as client:
            response = await client.get("/octocat/Hello-World", follow_redirects=False)

        assert response.status_code == 303
        assert response.headers["location"] == (f"/jobs/{harness.progress_job.job_id}")


async def test_url_swap_renders_private_repository_error_as_html(
    ui_factory: Any,
) -> None:
    harness = await ui_factory()
    harness.preflight.error = GitHubPreflightError("REPO_UNAVAILABLE")
    async with _client(harness) as client:
        response = await client.get("/octocat/Hello-World")

    assert response.status_code == 400
    assert response.headers["content-type"].startswith("text/html")
    assert "REPO_UNAVAILABLE" in response.text
    assert "Repository is unavailable." in response.text
    assert response.headers["cache-control"] == "no-store"


async def test_url_swap_renders_rate_limit_with_retry_after(ui_factory: Any) -> None:
    harness = await ui_factory()
    harness.intake.error = AppError("RATE_LIMITED", "Rate limit exceeded.", 429, retry_after=3600)
    async with _client(harness) as client:
        response = await client.get("/octocat/Hello-World")

    assert response.status_code == 429
    assert response.headers["retry-after"] == "3600"
    assert response.headers["content-type"].startswith("text/html")
    assert "RATE_LIMITED" in response.text


async def test_post_scans_returns_contract_and_location(ui_factory: Any) -> None:
    harness = await ui_factory()
    harness.intake.result = ScanIntakeResult(
        disposition="queued",
        job=harness.progress_job,
        result_url="/r/octocat/Hello-World/aaaaaaa",
    )
    async with _client(harness) as client:
        response = await client.post(
            "/api/scans",
            json={"repo_url": "https://github.com/octocat/Hello-World"},
        )

    assert response.status_code == 202
    assert response.headers["location"] == f"/jobs/{harness.progress_job.job_id}"
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "job_id": str(harness.progress_job.job_id),
        "status": "queued",
        "result_url": "/r/octocat/Hello-World/aaaaaaa",
        "events_url": f"/api/jobs/{harness.progress_job.job_id}/events",
    }


async def test_post_scans_returns_200_for_cached_scan(ui_factory: Any) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        response = await client.post(
            "/api/scans",
            json={"repo_url": "https://github.com/octocat/Hello-World"},
        )

    assert response.status_code == 200
    assert "location" not in response.headers
    assert response.json()["status"] == ScanJobStatus.COMPLETE.value


async def test_post_scans_rejects_invalid_json_and_url(ui_factory: Any) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        malformed = await client.post(
            "/api/scans",
            content=b"not-json",
            headers={"Content-Type": "application/json"},
        )
        invalid_url = await client.post(
            "/api/scans",
            json={"repo_url": "https://github.com.evil.test/octocat/Hello-World"},
        )

    assert malformed.status_code == 400
    assert malformed.json()["error"]["code"] == "INVALID_REQUEST"
    assert invalid_url.status_code == 400
    assert invalid_url.json()["error"]["code"] == "INVALID_REPO_URL"


async def test_job_page_subscribes_to_sse_and_complete_redirects_to_viewer(
    ui_factory: Any,
) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        queued = await client.get(f"/jobs/{harness.progress_job.job_id}")
        complete = await client.get(
            f"/jobs/{harness.completed_job.job_id}",
            follow_redirects=False,
        )
        missing = await client.get("/jobs/not-a-uuid")

    assert queued.status_code == 200
    assert queued.headers["cache-control"] == "no-store"
    assert f'data-events-url="/api/jobs/{harness.progress_job.job_id}/events"' in queued.text
    assert 'data-job-status="queued"' in queued.text
    assert "/static/job.js" in queued.text
    assert complete.status_code == 303
    assert complete.headers["location"] == "/r/octocat/Hello-World/aaaaaaa"
    assert missing.status_code == 404
    assert missing.headers["content-type"].startswith("text/html")
