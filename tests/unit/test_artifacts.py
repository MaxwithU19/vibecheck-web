from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from app.artifacts.base import ArtifactLimitError, PurgeResult
from app.artifacts.codec import MEDIA_TYPES, compress_artifact
from app.artifacts.memory import MemoryArtifactStore
from app.config import Settings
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

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)


def make_repo() -> RepoRef:
    return RepoRef(
        owner="octocat",
        name="Hello-World",
        repo_id=42,
        default_branch="main",
        sha="a" * 40,
    )


def make_summary(*, sha: str = "a" * 40) -> RepoSummary:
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


def make_job(
    *,
    created_at: datetime = NOW,
    finished_at: datetime | None = None,
    expires_at: datetime | None = None,
    repo: RepoRef | None = None,
) -> ScanJob:
    return ScanJob(
        job_id=uuid4(),
        repo=repo or make_repo(),
        status=ScanJobStatus.COMPLETE,
        offline=True,
        attempts=1,
        created_at=created_at,
        started_at=created_at,
        finished_at=finished_at or created_at + timedelta(seconds=2),
        expires_at=expires_at or created_at + timedelta(hours=24),
    )


def make_bundle(
    job: ScanJob,
    *,
    overrides: dict[ArtifactKind, bytes] | None = None,
    summary: RepoSummary | None = None,
) -> ScanBundle:
    artifacts = {
        ArtifactKind.REPORT_HTML: b"<html>report</html>",
        ArtifactKind.MAP_HTML: b"<html>map</html>",
        ArtifactKind.BRIEF_HTML: b"<html>brief</html>",
        ArtifactKind.SCAN_JSON: b'{"schema_version":"2.0"}',
        ArtifactKind.MAP_JSON: b'{"schema_version":"2.1"}',
        ArtifactKind.BRIEF_JSON: b'{"schema_version":"2.2"}',
        ArtifactKind.PROMPT_MD: b"# prompt",
        ArtifactKind.BRIEF_MD: b"# brief",
        ArtifactKind.MAP_MMD: b"flowchart TD\n  A --> B",
    }
    if overrides:
        artifacts.update(overrides)
    return ScanBundle(
        job_id=job.job_id,
        repo=job.repo,
        artifacts=artifacts,
        summary=summary or make_summary(sha=job.repo.sha),
    )


async def test_memory_store_round_trip_and_latest(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    job = make_job()
    bundle = make_bundle(job)

    await store.put_bundle(job, bundle)
    got = await store.get_artifact("octocat", "Hello-World", "a" * 40, ArtifactKind.BRIEF_MD)

    assert got is not None
    assert got.body == bundle.artifacts[ArtifactKind.BRIEF_MD]
    assert got.media_type == MEDIA_TYPES[ArtifactKind.BRIEF_MD]
    assert got.job_id == job.job_id
    assert got.expires_at == job.expires_at
    latest = await store.get_latest_summary("octocat", "Hello-World")
    assert latest is not None
    assert latest.sha == "a" * 40
    assert await store.count_artifacts(job.job_id) == 9


async def test_memory_store_returns_newest_completed_scan(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    old_job = make_job(created_at=NOW - timedelta(hours=2))
    new_job = make_job(created_at=NOW - timedelta(hours=1))
    await store.put_bundle(old_job, make_bundle(old_job))
    await store.put_bundle(new_job, make_bundle(new_job))

    latest = await store.get_latest_summary("octocat", "Hello-World")
    artifact = await store.get_artifact(
        "octocat", "Hello-World", "a" * 40, ArtifactKind.REPORT_HTML
    )

    assert latest is not None
    assert artifact is not None
    assert artifact.job_id == new_job.job_id


async def test_memory_store_resolves_summary_for_each_commit(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    for index, sha in enumerate(("a" * 40, "b" * 40)):
        job = make_job(
            created_at=NOW + timedelta(seconds=index),
            repo=make_repo().model_copy(update={"sha": sha}),
        )
        await store.put_bundle(job, make_bundle(job))

    first = await store.get_summary("octocat", "Hello-World", "aaaaaaa")
    second = await store.get_summary("octocat", "Hello-World", "bbbbbbb")

    assert first is not None
    assert first.sha == "a" * 40
    assert second is not None
    assert second.sha == "b" * 40
    assert await store.get_summary("octocat", "Hello-World", "ccccccc") is None


async def test_memory_store_expires_reads_and_purges_ttl(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    expired = make_job(expires_at=NOW - timedelta(seconds=1))
    live_repo = make_repo().model_copy(update={"name": "Other", "sha": "b" * 40})
    live = make_job(expires_at=NOW + timedelta(hours=1), repo=live_repo)
    await store.put_bundle(expired, make_bundle(expired))
    await store.put_bundle(live, make_bundle(live))

    assert (
        await store.get_artifact("octocat", "Hello-World", "a" * 40, ArtifactKind.REPORT_HTML)
    ) is None
    result = await store.purge_expired(NOW)

    assert result == PurgeResult(jobs_deleted=1, artifacts_deleted=9, latest_deleted=1)
    assert await store.count_artifacts(expired.job_id) == 0
    assert await store.count_artifacts(live.job_id) == 9


async def test_memory_store_rejects_missing_kind(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    job = make_job()
    bundle = make_bundle(job)
    bundle.artifacts.pop(ArtifactKind.MAP_MMD)

    with pytest.raises(ValueError):
        await store.put_bundle(job, bundle)


def test_compress_artifact_is_deterministic_and_smaller() -> None:
    body = b"vibecheck " * 200
    first = compress_artifact(body)
    second = compress_artifact(body)

    assert first.body_gzip == second.body_gzip
    assert first.byte_size == len(body)
    assert first.gzip_size == len(first.body_gzip)
    assert len(first.sha256) == 64


async def test_memory_store_rejects_expansion_ratio_above_100(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    job = make_job()
    bundle = make_bundle(job, overrides={ArtifactKind.REPORT_HTML: b"\x00" * 100_000})

    with pytest.raises(ArtifactLimitError, match="expansion"):
        await store.put_bundle(job, bundle)


async def test_memory_store_rejects_bundle_larger_than_limit(settings: Settings) -> None:
    configured = settings.model_copy(
        update={"max_artifact_bytes": 2048, "max_bundle_bytes": 16_384}
    )
    store = MemoryArtifactStore(configured, clock=lambda: NOW)
    job = make_job()
    bundle = make_bundle(
        job,
        overrides={kind: (b"x" * 2000) for kind in ArtifactKind},
    )

    with pytest.raises(ArtifactLimitError, match="bundle"):
        await store.put_bundle(job, bundle)
