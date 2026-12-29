from __future__ import annotations

import hashlib
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from app.artifacts.memory import MemoryArtifactStore
from app.badge import render_badge
from app.config import Settings
from app.factory import create_app
from app.models import (
    ArtifactKind,
    LensScores,
    ReadinessVerdict,
    RepoSummary,
    SeverityCounts,
)
from app.routes.badge import router as badge_router

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)


def make_summary(
    verdict: ReadinessVerdict = ReadinessVerdict.READY,
    *,
    label: str | None = None,
) -> RepoSummary:
    labels = {
        ReadinessVerdict.READY: "READY TO SHIP",
        ReadinessVerdict.FIX_BEFORE_LAUNCH: "FIX BEFORE LAUNCH",
        ReadinessVerdict.DO_NOT_DEPLOY: "DO NOT DEPLOY — CRITICAL LEAKS",
        ReadinessVerdict.UNKNOWN: "UNKNOWN",
    }
    return RepoSummary(
        owner="octocat",
        repo="Hello-World",
        sha="a" * 40,
        short_sha="a" * 7,
        schema_versions={"scan": "2.0", "map": "2.1", "brief": "2.2"},
        generated_at=NOW,
        verdict=verdict,
        readiness_label=label or labels[verdict],
        finding_count=1,
        severity_counts=SeverityCounts(fix_now=0, fix_soon=1, minor=0),
        lens_scores=LensScores(reliability=80, boundaries=80, architecture=80, ops=80),
        artifact_kinds=list(ArtifactKind),
        incomplete=False,
        warnings=[],
    )


@pytest.mark.parametrize(
    ("verdict", "text", "color"),
    [
        (ReadinessVerdict.READY, "ready", "#1a7f37"),
        (ReadinessVerdict.FIX_BEFORE_LAUNCH, "fix soon", "#8a5a00"),
        (ReadinessVerdict.DO_NOT_DEPLOY, "blocked", "#b42318"),
        (ReadinessVerdict.UNKNOWN, "no scan", "#57606a"),
    ],
)
def test_badge_contract(
    verdict: ReadinessVerdict,
    text: str,
    color: str,
) -> None:
    svg = render_badge(make_summary(verdict), "flat-square").decode("utf-8")

    assert f">{text}</text>" in svg
    assert f'fill="{color}"' in svg
    assert 'rx="0"' in svg
    assert 'height="20"' in svg
    assert 'role="img"' in svg
    assert "<script" not in svg
    assert "href=" not in svg and "xlink:" not in svg


def test_badge_flat_style_uses_rounded_corners() -> None:
    svg = render_badge(make_summary(), "flat").decode("utf-8")

    assert 'rx="3"' in svg
    assert 'rx="0"' not in svg


def test_badge_escapes_hostile_label() -> None:
    summary = make_summary().model_copy(update={"readiness_label": '<script>&"brew"</script>'})

    svg = render_badge(summary, "flat").decode("utf-8")

    assert "<script>" not in svg
    assert "&lt;script&gt;&amp;&quot;brew&quot;&lt;/script&gt;" in svg


def test_badge_handles_missing_scan() -> None:
    svg = render_badge(None, "flat-square").decode("utf-8")

    assert ">no scan</text>" in svg
    assert "#57606a" in svg


def test_badge_route_sets_headers_and_etag_304(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    app = create_app(settings, [badge_router])
    app.state.artifact_store = store
    client = TestClient(app)

    response = client.get("/badge/octocat/Hello-World.svg")

    assert response.status_code == 200
    assert response.headers["content-type"] == "image/svg+xml; charset=utf-8"
    assert response.headers["cache-control"] == "public, max-age=300"
    assert response.headers["x-content-type-options"] == "nosniff"
    expected_etag = '"' + hashlib.sha256(response.content).hexdigest() + '"'
    assert response.headers["etag"] == expected_etag

    cached = client.get(
        "/badge/octocat/Hello-World.svg",
        headers={"If-None-Match": expected_etag},
    )
    assert cached.status_code == 304
    assert cached.content == b""
    assert cached.headers["etag"] == expected_etag
    assert cached.headers["cache-control"] == "public, max-age=300"


def test_badge_route_rejects_invalid_style_and_repo(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    app = create_app(settings, [badge_router])
    app.state.artifact_store = store
    client = TestClient(app)

    invalid_style = client.get("/badge/octocat/Hello-World.svg?style=plastic")
    invalid_repo = client.get("/badge/api/Hello-World.svg")

    assert invalid_style.status_code == 400
    assert invalid_style.json()["error"]["code"] == "INVALID_BADGE_STYLE"
    assert invalid_repo.status_code == 400
