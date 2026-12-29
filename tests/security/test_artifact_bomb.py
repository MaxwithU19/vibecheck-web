from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from app.artifacts.base import ArtifactLimitError
from app.artifacts.codec import CompressedArtifact, compress_artifact, decompress_artifact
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


def _bundle_with_bomb() -> tuple[ScanJob, ScanBundle]:
    repo = RepoRef(
        owner="owner",
        name="repo",
        repo_id=1,
        default_branch="main",
        sha="a" * 40,
    )
    job = ScanJob(
        job_id=uuid4(),
        repo=repo,
        status=ScanJobStatus.COMPLETE,
        offline=True,
        attempts=1,
        created_at=NOW,
        finished_at=NOW,
        expires_at=NOW,
    )
    summary = RepoSummary(
        owner="owner",
        repo="repo",
        sha="a" * 40,
        short_sha="a" * 7,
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
    artifacts = {kind: b"safe" for kind in ArtifactKind}
    artifacts[ArtifactKind.REPORT_HTML] = b"A" * 200_000
    return job, ScanBundle(
        job_id=job.job_id,
        repo=repo,
        artifacts=artifacts,
        summary=summary,
    )


def test_write_guard_rejects_max_size_incompressible_artifact() -> None:
    body = os.urandom(8_388_608)

    with pytest.raises(ArtifactLimitError, match="compressed"):
        compress_artifact(body)


def test_write_guard_rejects_compressed_expansion_at_small_boundary() -> None:
    body = os.urandom(2048)

    with pytest.raises(ArtifactLimitError, match="compressed"):
        compress_artifact(body, max_bytes=2048)


async def test_write_guard_rejects_100_to_1_artifact_bomb(settings: Settings) -> None:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    job, bundle = _bundle_with_bomb()

    with pytest.raises(ArtifactLimitError, match="expansion"):
        await store.put_bundle(job, bundle)


def test_read_guard_rejects_forged_ratio_before_decompression() -> None:
    body = b"A" * 100_000
    compressed = compress_artifact(body, max_ratio=1000)
    forged = CompressedArtifact(
        body_gzip=compressed.body_gzip,
        byte_size=100_000,
        gzip_size=len(compressed.body_gzip),
        sha256=hashlib.sha256(body).hexdigest(),
    )

    with pytest.raises(ArtifactLimitError, match="expansion"):
        decompress_artifact(forged)


def test_read_guard_rejects_checksum_mismatch() -> None:
    compressed = compress_artifact(b"trusted content")
    forged = CompressedArtifact(
        body_gzip=compressed.body_gzip,
        byte_size=compressed.byte_size,
        gzip_size=compressed.gzip_size,
        sha256="0" * 64,
    )

    with pytest.raises(ArtifactLimitError, match="checksum"):
        decompress_artifact(forged)


def test_read_guard_rejects_inflated_size_mismatch() -> None:
    body = b"A" * 10_000
    compressed = compress_artifact(body, max_ratio=1000)
    forged = CompressedArtifact(
        body_gzip=compressed.body_gzip,
        byte_size=9_999,
        gzip_size=compressed.gzip_size,
        sha256=compressed.sha256,
    )

    with pytest.raises(ArtifactLimitError, match="size"):
        decompress_artifact(forged, max_ratio=1000)
