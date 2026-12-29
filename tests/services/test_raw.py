from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from app.artifacts.base import ArtifactError
from app.artifacts.memory import MemoryArtifactStore
from app.config import Settings
from app.factory import create_app
from app.models import (
    ArtifactKind,
    LensScores,
    ReadinessVerdict,
    RepoRef,
    RepoSummary,
    ScanBundle,
    ScanJob,
    ScanJobStatus,
    SeverityCounts,
)
from app.raw import sanitize_mermaid
from app.routes.artifacts import router as artifacts_router
from app.routes.pages import router as pages_router
from app.routes.raw import router as raw_router

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
SHA = "a" * 40


def make_repo(*, sha: str = SHA) -> RepoRef:
    return RepoRef(
        owner="octocat",
        name="Hello-World",
        repo_id=42,
        default_branch="main",
        sha=sha,
    )


def make_summary(*, sha: str = SHA) -> RepoSummary:
    return RepoSummary(
        owner="octocat",
        repo="Hello-World",
        sha=sha,
        short_sha=sha[:7],
        schema_versions={"scan": "2.0", "map": "2.1", "brief": "2.2"},
        generated_at=NOW,
        verdict=ReadinessVerdict.READY,
        readiness_label="READY TO SHIP",
        finding_count=0,
        severity_counts=SeverityCounts(fix_now=0, fix_soon=0, minor=0),
        lens_scores=LensScores(reliability=100, boundaries=100, architecture=100, ops=100),
        artifact_kinds=list(ArtifactKind),
        incomplete=False,
        warnings=[],
    )


def make_artifacts(*, short_sha: str = SHA[:7]) -> dict[ArtifactKind, bytes]:
    return {
        ArtifactKind.REPORT_HTML: f"<html>report {short_sha}</html>".encode(),
        ArtifactKind.MAP_HTML: b"<html>map</html>",
        ArtifactKind.BRIEF_HTML: b"<html>brief</html>",
        ArtifactKind.SCAN_JSON: b'{"schema_version":"2.0"}',
        ArtifactKind.MAP_JSON: b'{"schema_version":"2.1"}',
        ArtifactKind.BRIEF_JSON: b'{"schema_version":"2.2"}',
        ArtifactKind.PROMPT_MD: b"# Prompt bundle\n\nDo the review.\n",
        ArtifactKind.BRIEF_MD: b"# Brief\n\nRead the entry point.\n",
        ArtifactKind.MAP_MMD: b"flowchart TD\n  A --> B\n",
    }


async def make_store(
    settings: Settings,
    *,
    prompt: bytes = b"# Prompt bundle\n\nDo the review.\n",
    brief: bytes = b"# Brief\n\nRead the entry point.\n",
    mermaid: bytes = b"flowchart TD\n  A --> B\n",
) -> MemoryArtifactStore:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    job = ScanJob(
        job_id=UUID("00000000-0000-4000-8000-000000000042"),
        repo=make_repo(),
        status=ScanJobStatus.COMPLETE,
        offline=True,
        attempts=1,
        created_at=NOW,
        finished_at=NOW,
        expires_at=NOW + timedelta(hours=24),
    )
    artifacts = make_artifacts()
    artifacts[ArtifactKind.PROMPT_MD] = prompt
    artifacts[ArtifactKind.BRIEF_MD] = brief
    artifacts[ArtifactKind.MAP_MMD] = mermaid
    bundle = ScanBundle(
        job_id=job.job_id,
        repo=job.repo,
        summary=make_summary(),
        artifacts=artifacts,
    )
    await store.put_bundle(job, bundle)
    return store


def make_client(settings: Settings, store: MemoryArtifactStore) -> TestClient:
    app = create_app(settings, [raw_router])
    app.state.artifact_store = store
    return TestClient(app)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("%%{init: {'theme':'dark'}}%%\nflowchart TD\n  A --> B", "flowchart TD\n  A --> B"),
        ("graph LR\n  A --> B", "graph LR\n  A --> B"),
        ("flowchart TD\x00\n  A\x01 --> B\t", "flowchart TD\n  A --> B"),
    ],
)
def test_sanitize_mermaid_directives_and_controls(source: str, expected: str) -> None:
    assert sanitize_mermaid(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "flowchart TD\n  A[<script>alert(1)</script>] --> B",
        "flowchart TD\n  A[<iframe src=x>] --> B",
        "flowchart TD\n  A[img onerror=alert(1)] --> B",
        'flowchart TD\n  click A "https://evil.test"',
        "sequenceDiagram\n  Alice->>Bob: hello",
        'flowchart TD\n  A["https://evil.test"] --> B',
    ],
)
def test_sanitize_mermaid_rejects_active_or_non_flowchart_content(source: str) -> None:
    with pytest.raises(ArtifactError) as error:
        sanitize_mermaid(source)

    assert error.value.code == "INVALID_ARTIFACT"


def test_sanitize_mermaid_rejects_non_utf8() -> None:
    with pytest.raises(ArtifactError) as error:
        sanitize_mermaid(b"flowchart TD\n\xff")

    assert error.value.code == "INVALID_ARTIFACT"


def test_sanitize_mermaid_truncates_to_65536_bytes() -> None:
    source = "flowchart TD\n" + ("A" * 70_000)

    result = sanitize_mermaid(source)

    assert len(result.encode("utf-8")) <= 65_536
    assert result.startswith("flowchart TD")


async def test_markdown_export_combines_prompt_and_brief_verbatim(settings: Settings) -> None:
    prompt = b"# Prompt\n\nKeep <this> & bytes.\n"
    brief = b"# Brief\n\n- step one\n"
    store = await make_store(settings, prompt=prompt, brief=brief)
    client = make_client(settings, store)

    response = client.get("/octocat/Hello-World.md")

    assert response.status_code == 200
    assert response.content == prompt + b"\n\n---\n\n" + brief
    assert response.headers["content-type"] == "text/markdown; charset=utf-8"
    assert response.headers["content-disposition"] == "inline"
    assert response.headers["cache-control"] == "no-store"


async def test_markdown_export_keeps_valid_utf8_bytes_unchanged(settings: Settings) -> None:
    prompt = "# Prompt\n\n日本語 and emoji 🚀\n".encode()
    store = await make_store(settings, prompt=prompt)
    client = make_client(settings, store)

    response = client.get("/octocat/Hello-World.md")

    assert response.status_code == 200
    assert response.content.startswith(prompt)


async def test_markdown_export_rejects_invalid_utf8(settings: Settings) -> None:
    store = await make_store(settings, prompt=b"bad \xff utf8")
    client = make_client(settings, store)

    response = client.get("/octocat/Hello-World.md")

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_ARTIFACT"


async def test_mermaid_export_sanitizes_and_sets_plain_text_headers(settings: Settings) -> None:
    store = await make_store(
        settings,
        mermaid=b"%%{init: {'theme':'dark'}}%%\nflowchart TD\n  A --> B\n",
    )
    client = make_client(settings, store)

    response = client.get("/octocat/Hello-World.mmd")

    assert response.status_code == 200
    assert response.text == "flowchart TD\n  A --> B"
    assert response.headers["content-type"] == "text/plain; charset=utf-8"
    assert response.headers["content-disposition"] == 'inline; filename="octocat-Hello-World.mmd"'
    assert response.headers["cache-control"] == "no-store"


async def test_mermaid_export_rejects_hostile_saved_artifact(settings: Settings) -> None:
    store = await make_store(
        settings,
        mermaid=b"flowchart TD\n  A[<script>alert(1)</script>] --> B",
    )
    client = make_client(settings, store)

    response = client.get("/octocat/Hello-World.mmd")

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_ARTIFACT"
    assert "<script>" not in response.text


async def test_summary_json_etag_and_cache_headers(settings: Settings) -> None:
    store = await make_store(settings)
    client = make_client(settings, store)

    response = client.get(f"/api/r/octocat/Hello-World/{SHA[:7]}/summary.json")

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert response.headers["cache-control"] == "public, max-age=300"
    assert response.json()["short_sha"] == SHA[:7]
    expected_etag = '"' + hashlib.sha256(response.content).hexdigest() + '"'
    assert response.headers["etag"] == expected_etag

    cached = client.get(
        f"/api/r/octocat/Hello-World/{SHA[:7]}/summary.json",
        headers={"If-None-Match": expected_etag},
    )
    assert cached.status_code == 304
    assert cached.content == b""
    assert cached.headers["etag"] == expected_etag


async def test_raw_routes_return_404_for_missing_scan(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    client = make_client(settings, store)

    assert client.get("/octocat/Missing.md").status_code == 404
    assert client.get("/octocat/Missing.mmd").status_code == 404
    assert client.get(f"/api/r/octocat/Missing/{SHA[:7]}/summary.json").status_code == 404


async def test_summary_route_rejects_mismatched_short_sha_and_invalid_repo(
    settings: Settings,
) -> None:
    store = await make_store(settings)
    client = make_client(settings, store)

    mismatch = client.get("/api/r/octocat/Hello-World/bbbbbbb/summary.json")
    invalid = client.get("/api/r/api/Hello-World/aaaaaaa/summary.json")

    assert mismatch.status_code == 404
    assert invalid.status_code == 400


async def test_old_commit_links_remain_readable_after_newer_scan(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    commits = (
        ("a" * 40, UUID("00000000-0000-4000-8000-00000000000a"), NOW),
        ("b" * 40, UUID("00000000-0000-4000-8000-00000000000b"), NOW + timedelta(seconds=1)),
    )
    for sha, job_id, completed_at in commits:
        repo = make_repo(sha=sha)
        job = ScanJob(
            job_id=job_id,
            repo=repo,
            status=ScanJobStatus.COMPLETE,
            offline=True,
            attempts=1,
            created_at=completed_at,
            finished_at=completed_at,
            expires_at=NOW + timedelta(hours=24),
        )
        bundle = ScanBundle(
            job_id=job_id,
            repo=repo,
            summary=make_summary(sha=sha),
            artifacts=make_artifacts(short_sha=sha[:7]),
        )
        await store.put_bundle(job, bundle)

    app = create_app(settings, [artifacts_router, raw_router, pages_router])
    app.state.artifact_store = store
    client = TestClient(app)

    for sha, _job_id, _completed_at in commits:
        short_sha = sha[:7]
        viewer = client.get(f"/r/octocat/Hello-World/{short_sha}")
        artifact = client.get(f"/artifacts/octocat/Hello-World/{short_sha}/report.html")
        summary = client.get(f"/api/r/octocat/Hello-World/{short_sha}/summary.json")

        assert viewer.status_code == 200
        assert f"octocat/Hello-World@{short_sha}" in viewer.text
        assert artifact.status_code == 200
        assert f"report {short_sha}" in artifact.text
        assert summary.status_code == 200
        assert summary.json()["sha"] == sha
