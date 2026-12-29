from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.artifacts.memory import MemoryArtifactStore
from app.config import Settings
from app.errors import AppError
from app.factory import create_app
from app.models import (
    ArtifactKind,
    LensScores,
    ReadinessVerdict,
    RepoRef,
    RepoSummary,
    ScanBundle,
    ScanIntakeResult,
    ScanJob,
    ScanJobStatus,
    SeverityCounts,
)
from app.routes import artifacts as artifact_routes
from app.routes import badge as badge_routes
from app.routes import jobs as job_routes
from app.routes import mcp as mcp_routes
from app.routes import pages as page_routes
from app.routes import raw as raw_routes
from app.security.rate_limit import RateLimitDecision

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
OWNER = "octocat"
REPO = "Hello-World"
SHA = "a" * 40
SHORT_SHA = SHA[:7]
JOB_ID = UUID("00000000-0000-4000-8000-000000000310")
STATIC_DIR = Path(__file__).resolve().parents[2] / "app" / "static"


def make_repo(owner: str = OWNER, name: str = REPO) -> RepoRef:
    return RepoRef(
        owner=owner,
        name=name,
        repo_id=42,
        default_branch="main",
        sha=SHA,
    )


def make_job(
    *,
    repo: RepoRef | None = None,
    status: ScanJobStatus = ScanJobStatus.QUEUED,
) -> ScanJob:
    created = NOW
    return ScanJob(
        job_id=JOB_ID,
        repo=repo or make_repo(),
        status=status,
        offline=True,
        attempts=1,
        created_at=created,
        finished_at=created if status == ScanJobStatus.COMPLETE else None,
        expires_at=created + timedelta(hours=24),
    )


def make_summary(
    *,
    verdict: ReadinessVerdict = ReadinessVerdict.FIX_BEFORE_LAUNCH,
    readiness_label: str = "FIX BEFORE LAUNCH",
    warnings: list[str] | None = None,
) -> RepoSummary:
    return RepoSummary(
        owner=OWNER,
        repo=REPO,
        sha=SHA,
        short_sha=SHORT_SHA,
        schema_versions={"scan": "2.0", "map": "2.1", "brief": "2.2"},
        generated_at=NOW,
        verdict=verdict,
        readiness_label=readiness_label,
        finding_count=3,
        severity_counts=SeverityCounts(fix_now=1, fix_soon=1, minor=1),
        lens_scores=LensScores(reliability=87, boundaries=92, architecture=84, ops=78),
        artifact_kinds=list(ArtifactKind),
        incomplete=False,
        warnings=warnings or [],
    )


def make_artifacts() -> dict[ArtifactKind, bytes]:
    return {
        ArtifactKind.REPORT_HTML: b"<html><body><h1>Report</h1></body></html>",
        ArtifactKind.MAP_HTML: b"<html><body><h1>Map</h1></body></html>",
        ArtifactKind.BRIEF_HTML: b"<html><body><h1>Brief</h1></body></html>",
        ArtifactKind.SCAN_JSON: (
            b'{"schema_version":"2.0","findings":'
            b'[{"id":"f1","severity":"fix_now","title":"Finding"}]}'
        ),
        ArtifactKind.MAP_JSON: b'{"schema_version":"2.1","nodes":[]}',
        ArtifactKind.BRIEF_JSON: b'{"schema_version":"2.2","questions":[]}',
        ArtifactKind.PROMPT_MD: b"# Prompt\n",
        ArtifactKind.BRIEF_MD: b"# Brief\n",
        ArtifactKind.MAP_MMD: b"flowchart TD\n  A --> B\n",
    }


def make_bundle(
    *,
    artifacts: dict[ArtifactKind, bytes] | None = None,
    summary: RepoSummary | None = None,
) -> ScanBundle:
    return ScanBundle(
        job_id=JOB_ID,
        repo=make_repo(),
        artifacts=artifacts or make_artifacts(),
        summary=summary or make_summary(),
    )


class RecordingPreflight:
    def __init__(self, repo: RepoRef | None = None) -> None:
        self.repo = repo or make_repo()
        self.calls: list[tuple[str, str]] = []
        self.error: AppError | None = None

    async def resolve(self, owner: str, name: str) -> RepoRef:
        self.calls.append((owner, name))
        if self.error is not None:
            raise self.error
        return self.repo.model_copy(update={"owner": owner, "name": name})


class FakeIntake:
    def __init__(self, job: ScanJob | None = None) -> None:
        self.job = job or make_job()
        self.calls: list[tuple[RepoRef, str]] = []

    async def prepare(self, repo: RepoRef, ip_hash: str) -> ScanIntakeResult:
        self.calls.append((repo, ip_hash))
        return ScanIntakeResult(
            disposition="coalesced",
            job=self.job,
            result_url=f"/r/{repo.owner}/{repo.name}/{repo.short_sha}",
        )


class FakeJobRepository:
    def __init__(self) -> None:
        self.jobs: dict[UUID, ScanJob] = {}

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        return self.jobs.get(UUID(str(job_id)))


class AllowAllLimiter:
    async def allow(
        self,
        _scope: str,
        _ip_hash: str,
        _limit: int,
        _window_seconds: int | float,
    ) -> RateLimitDecision:
        return RateLimitDecision(True, 1, 0)


@dataclass(slots=True)
class RedTeamHarness:
    app: FastAPI
    settings: Settings
    store: MemoryArtifactStore
    preflight: RecordingPreflight
    intake: FakeIntake
    job_repository: FakeJobRepository
    bundle: ScanBundle


@pytest.fixture
def redteam_summary() -> Any:
    return make_summary


@pytest.fixture
def redteam_artifacts() -> dict[ArtifactKind, bytes]:
    return make_artifacts()


@pytest.fixture
async def redteam_factory(
    settings: Settings,
) -> Any:
    async def build(
        *,
        artifacts: dict[ArtifactKind, bytes] | None = None,
        summary: RepoSummary | None = None,
        preflight: RecordingPreflight | None = None,
        intake: FakeIntake | None = None,
    ) -> RedTeamHarness:
        bundle = make_bundle(artifacts=artifacts, summary=summary)
        store = MemoryArtifactStore(settings, clock=lambda: NOW)
        await store.put_bundle(make_job(), bundle)
        completed = await store.get_job(JOB_ID)
        assert completed is not None
        active_preflight = preflight or RecordingPreflight()
        active_intake = intake or FakeIntake()
        job_repository = FakeJobRepository()
        job_repository.jobs[JOB_ID] = completed
        app = create_app(settings)
        app.state.artifact_store = store
        app.state.job_repository = job_repository
        app.state.github_preflight = active_preflight
        app.state.scan_intake = active_intake
        app.state.mcp_rate_limiter = AllowAllLimiter()
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
        for router in (
            artifact_routes.router,
            badge_routes.router,
            raw_routes.router,
            mcp_routes.router,
            job_routes.router,
            page_routes.router,
        ):
            app.include_router(router)
        return RedTeamHarness(
            app=app,
            settings=settings,
            store=store,
            preflight=active_preflight,
            intake=active_intake,
            job_repository=job_repository,
            bundle=bundle,
        )

    return build
