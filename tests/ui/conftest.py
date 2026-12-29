from __future__ import annotations

import asyncio
import contextlib
import json
import socket
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from playwright.async_api import Browser, async_playwright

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
from app.routes.artifacts import router as artifacts_router
from app.routes.jobs import router as jobs_router
from app.routes.pages import router as pages_router

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
SHA = "a" * 40
SHORT_SHA = SHA[:7]
JOB_ID = UUID("00000000-0000-4000-8000-000000000010")
PROGRESS_JOB_ID = UUID("00000000-0000-4000-8000-000000000011")
STATIC_DIR = Path(__file__).resolve().parents[2] / "app" / "static"


def make_repo() -> RepoRef:
    return RepoRef(
        owner="octocat",
        name="Hello-World",
        repo_id=42,
        default_branch="main",
        sha=SHA,
    )


def make_job(
    *,
    job_id: UUID = JOB_ID,
    status: ScanJobStatus = ScanJobStatus.QUEUED,
    repo: RepoRef | None = None,
) -> ScanJob:
    return ScanJob(
        job_id=job_id,
        repo=repo or make_repo(),
        status=status,
        offline=True,
        attempts=1,
        created_at=NOW,
        finished_at=NOW if status == ScanJobStatus.COMPLETE else None,
        expires_at=NOW + timedelta(hours=24),
    )


def make_summary(
    *,
    verdict: ReadinessVerdict = ReadinessVerdict.FIX_BEFORE_LAUNCH,
    warnings: list[str] | None = None,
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
        sha=SHA,
        short_sha=SHORT_SHA,
        schema_versions={"scan": "2.0", "map": "2.1", "brief": "2.2"},
        generated_at=NOW,
        verdict=verdict,
        readiness_label=labels[verdict],
        finding_count=12,
        severity_counts=SeverityCounts(fix_now=2, fix_soon=3, minor=7),
        lens_scores=LensScores(reliability=87, boundaries=92, architecture=84, ops=78),
        artifact_kinds=list(ArtifactKind),
        incomplete=False,
        warnings=warnings or ["Generated from the pinned public commit."],
    )


def make_bundle(
    *,
    job_id: UUID = JOB_ID,
    summary: RepoSummary | None = None,
) -> ScanBundle:
    artifacts = {
        ArtifactKind.REPORT_HTML: (
            b"<!doctype html><html><body><h1>Security report</h1>"
            b'<p data-kind="report">Report content</p></body></html>'
        ),
        ArtifactKind.MAP_HTML: (
            b"<!doctype html><html><body><h1>Architecture map</h1>"
            b'<p data-kind="map">Map content</p></body></html>'
        ),
        ArtifactKind.BRIEF_HTML: (
            b"<!doctype html><html><body><h1>Launch brief</h1>"
            b'<p data-kind="brief">Brief content</p></body></html>'
        ),
        ArtifactKind.SCAN_JSON: b'{"schema_version":"2.0","findings":[]}',
        ArtifactKind.MAP_JSON: b'{"schema_version":"2.1","nodes":[]}',
        ArtifactKind.BRIEF_JSON: b'{"schema_version":"2.2","questions":[]}',
        ArtifactKind.PROMPT_MD: b"# Prompt bundle\nReview the public repository.\n",
        ArtifactKind.BRIEF_MD: b"# Brief\nPrepare for launch.\n",
        ArtifactKind.MAP_MMD: b"flowchart TD\n  app --> database\n",
    }
    return ScanBundle(
        job_id=job_id,
        repo=make_repo(),
        artifacts=artifacts,
        summary=summary or make_summary(),
    )


class FakePreflight:
    def __init__(self, repo: RepoRef) -> None:
        self.repo = repo
        self.calls: list[tuple[str, str]] = []
        self.error: AppError | None = None

    async def resolve(self, owner: str, name: str) -> RepoRef:
        self.calls.append((owner, name))
        if self.error is not None:
            raise self.error
        return self.repo.model_copy(update={"owner": owner, "name": name})


class FakeIntake:
    def __init__(self, result: ScanIntakeResult) -> None:
        self.result = result
        self.error: AppError | None = None
        self.calls: list[tuple[RepoRef, str]] = []

    async def prepare(self, repo: RepoRef, ip_hash: str) -> ScanIntakeResult:
        self.calls.append((repo, ip_hash))
        if self.error is not None:
            raise self.error
        return self.result


class FakeJobRepository:
    def __init__(self) -> None:
        self.jobs: dict[UUID, ScanJob] = {}

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        return self.jobs.get(UUID(str(job_id)))


@dataclass(slots=True)
class UIHarness:
    app: FastAPI
    settings: Settings
    store: MemoryArtifactStore
    repo: RepoRef
    completed_job: ScanJob
    progress_job: ScanJob
    bundle: ScanBundle
    preflight: FakePreflight
    intake: FakeIntake
    job_repository: FakeJobRepository


@pytest.fixture
async def ui_factory(settings: Settings) -> Callable[..., Any]:
    async def build(
        overrides: dict[str, Any] | None = None,
        *,
        summary: RepoSummary | None = None,
    ) -> UIHarness:
        active_settings = settings.model_copy(update=overrides or {})
        repo = make_repo()
        queued_job = make_job(repo=repo)
        progress_job = make_job(job_id=PROGRESS_JOB_ID, repo=repo)
        bundle = make_bundle(job_id=queued_job.job_id, summary=summary)
        store = MemoryArtifactStore(active_settings, clock=lambda: NOW)
        await store.put_bundle(queued_job, bundle)
        completed_job = await store.get_job(queued_job.job_id)
        assert completed_job is not None
        job_repository = FakeJobRepository()
        job_repository.jobs[completed_job.job_id] = completed_job
        job_repository.jobs[progress_job.job_id] = progress_job
        preflight = FakePreflight(repo)
        intake = FakeIntake(
            ScanIntakeResult(
                disposition="cached",
                job=completed_job,
                result_url=f"/r/{repo.owner}/{repo.name}/{repo.short_sha}",
            )
        )
        app = create_app(active_settings, extra_routers=(artifacts_router,))
        app.state.artifact_store = store
        app.state.job_repository = job_repository
        app.state.github_preflight = preflight
        app.state.scan_intake = intake
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
        app.include_router(jobs_router)
        app.include_router(pages_router)
        return UIHarness(
            app=app,
            settings=active_settings,
            store=store,
            repo=repo,
            completed_job=completed_job,
            progress_job=progress_job,
            bundle=bundle,
            preflight=preflight,
            intake=intake,
            job_repository=job_repository,
        )

    return build


@contextlib.asynccontextmanager
async def client_for(harness: UIHarness) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=harness.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost:8000") as client:
        yield client


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _install_sse_stub(app: FastAPI) -> None:
    @app.get("/api/jobs/{job_id}/events")
    async def test_job_events(job_id: str) -> StreamingResponse:
        async def stream() -> AsyncIterator[str]:
            stages = [
                ("preflight", {}),
                ("scanning", {"artifact": "scan"}),
                ("mapping", {"artifact": "map"}),
                ("briefing", {"artifact": "brief"}),
                (
                    "complete",
                    {
                        "result_url": f"/r/{make_repo().owner}/{make_repo().name}/{SHORT_SHA}",
                        "summary_url": (
                            f"/api/r/{make_repo().owner}/{make_repo().name}/{SHORT_SHA}/summary.json"
                        ),
                        "artifact_kinds": [kind.value for kind in ArtifactKind],
                    },
                ),
            ]
            for seq, (stage, data) in enumerate(stages, start=1):
                event = {
                    "event": stage,
                    "data": data,
                    "seq": seq,
                    "ts": "2026-12-29T12:00:00Z",
                }
                yield (
                    f"id: {seq}\nevent: {stage}\n"
                    f"data: {json.dumps(event, separators=(',', ':'))}\n\n"
                )
                await asyncio.sleep(0.03)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    app.router.routes.insert(0, app.router.routes.pop())


@pytest.fixture
def live_ui_server(
    ui_factory: Callable[..., Any],
    settings: Settings,
) -> Callable[..., Any]:
    @contextlib.asynccontextmanager
    async def start(
        *,
        overrides: dict[str, Any] | None = None,
        install_sse: bool = True,
    ) -> AsyncIterator[tuple[UIHarness, str]]:
        port = _free_port()
        origin = f"http://127.0.0.1:{port}"
        active_overrides = {"primary_origin": origin, **(overrides or {})}
        harness = await ui_factory(active_overrides)
        if install_sse:
            _install_sse_stub(harness.app)
        config = uvicorn.Config(
            harness.app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
        )
        server = uvicorn.Server(config)
        task = asyncio.create_task(server.serve())
        try:
            for _ in range(200):
                if server.started:
                    break
                await asyncio.sleep(0.01)
            if not server.started:
                raise RuntimeError("live UI server did not start")
            yield harness, origin
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, timeout=5)

    return start


@pytest.fixture
async def browser() -> AsyncIterator[Browser]:
    async with async_playwright() as playwright:
        instance = await playwright.chromium.launch(headless=True)
        try:
            yield instance
        finally:
            await instance.close()
