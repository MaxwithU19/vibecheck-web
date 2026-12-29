from __future__ import annotations

import re
from typing import Any

import httpx

from app.models import ReadinessVerdict

SHA = "a" * 40

CLIENT_BASE_URL = "http://localhost:8000"


def _client(harness: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url=CLIENT_BASE_URL,
    )


async def test_viewer_has_required_header_actions_tabs_and_opaque_iframes(
    ui_factory: Any,
) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        response = await client.get("/r/octocat/Hello-World/aaaaaaa")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    csp = response.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "frame-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "script-src 'self'" in csp

    html = response.text
    assert "octocat/Hello-World@aaaaaaa" in html
    assert "FIX BEFORE LAUNCH" in html
    assert "12 findings" in html
    for text in ("Reliability", "Boundaries", "Architecture", "Ops"):
        assert text in html
    for score in ("87", "92", "84", "78"):
        assert score in html
    assert "2026-12-29 12:00 UTC" in html
    assert f"https://github.com/octocat/Hello-World/commit/{SHA}" in html

    for action in (
        "Copy share link",
        "Copy prompt bundle",
        "Download .mmd",
        "Copy badge markdown",
        "Re-scan",
    ):
        assert action in html

    assert html.count('role="tab"') == 3
    assert html.count('sandbox="allow-scripts"') == 3
    assert "allow-same-origin" not in html
    assert html.count("data-artifact-kind") == 3
    for kind in ("report.html", "map.html", "brief.html"):
        assert f"/artifacts/octocat/Hello-World/aaaaaaa/{kind}" in html

    assert "data-theme-toggle" in html
    assert "/static/app.css" in html
    assert "/static/viewer.js" in html
    assert "<style" not in html.lower()
    assert not re.search(r"\sstyle=", html)
    assert not re.search(r"\son[a-z]+=", html, re.IGNORECASE)
    script_tags = re.findall(r"<script([^>]*)>(.*?)</script>", html, re.DOTALL)
    assert script_tags
    assert all("src=" in attributes and not body.strip() for attributes, body in script_tags)


async def test_viewer_escapes_untrusted_summary_warnings(ui_factory: Any) -> None:
    harness = await ui_factory()
    hostile_summary = harness.bundle.summary.model_copy(
        update={"warnings": ['<img src=x onerror="alert(1)">']}
    )
    hostile = await ui_factory(summary=hostile_summary)
    async with _client(hostile) as client:
        response = await client.get("/r/octocat/Hello-World/aaaaaaa")

    assert response.status_code == 200
    assert "<img src=x" not in response.text
    assert "&lt;img src=x onerror=&#34;alert(1)&#34;&gt;" in response.text


async def test_viewer_rejects_invalid_or_missing_scan_routes(ui_factory: Any) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        invalid = await client.get("/r/octocat/Hello-World/ZZZZZZZ")
        missing = await client.get("/r/other/repository/aaaaaaa")

    assert invalid.status_code == 400
    assert invalid.headers["content-type"].startswith("text/html")
    assert "INVALID_SHA" in invalid.text
    assert missing.status_code == 404
    assert missing.headers["content-type"].startswith("text/html")
    assert "SCAN_NOT_FOUND" in missing.text


async def test_viewer_uses_artifact_origin_without_weakening_sandbox(
    ui_factory: Any,
) -> None:
    harness = await ui_factory({"artifact_origin": "https://artifacts.example.test"})
    async with _client(harness) as client:
        response = await client.get("/r/octocat/Hello-World/aaaaaaa")

    assert response.status_code == 200
    csp = response.headers["content-security-policy"]
    assert "frame-src 'self' https://artifacts.example.test" in csp
    assert (
        'data-artifact-src="https://artifacts.example.test'
        '/artifacts/octocat/Hello-World/aaaaaaa/report.html"'
    ) in response.text
    assert response.text.count('sandbox="allow-scripts"') == 3
    assert "allow-same-origin" not in response.text


async def test_viewer_readiness_variants_have_distinct_pill_classes(
    ui_factory: Any,
) -> None:
    harness = await ui_factory()
    for verdict, expected_text in (
        ("ready", "READY TO SHIP"),
        ("do_not_deploy", "DO NOT DEPLOY — CRITICAL LEAKS"),
        ("unknown", "UNKNOWN"),
    ):
        summary = harness.bundle.summary.model_copy(
            update={
                "verdict": ReadinessVerdict(verdict),
                "readiness_label": expected_text,
            }
        )
        variant = await ui_factory(summary=summary)
        async with _client(variant) as client:
            response = await client.get("/r/octocat/Hello-World/aaaaaaa")

        assert response.status_code == 200
        assert expected_text in response.text
        assert f'data-verdict="{verdict}"' in response.text
