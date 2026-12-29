from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from playwright.async_api import Browser, async_playwright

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
JOB_ID = UUID("00000000-0000-4000-8000-000000000510")
STATIC_DIR = Path(__file__).resolve().parents[2] / "app" / "static"

XSS_SCRIPT = (
    "<script>try{window.parent.document.body.dataset.pwned='1';alert(1);}catch(error){}</script>"
)


class FakePreflight:
    def __init__(self, repo: RepoRef) -> None:
        self.repo = repo

    async def resolve(self, owner: str, name: str) -> RepoRef:
        return self.repo.model_copy(update={"owner": owner, "name": name})


class FakeIntake:
    def __init__(self, job: ScanJob) -> None:
        self.job = job

    async def prepare(self, repo: RepoRef, _ip_hash: str) -> ScanIntakeResult:
        return ScanIntakeResult(
            disposition="coalesced",
            job=self.job,
            result_url=f"/r/{repo.owner}/{repo.name}/{repo.short_sha}",
        )


class AllowAllLimiter:
    async def allow(
        self,
        _scope: str,
        _ip_hash: str,
        _limit: int,
        _window_seconds: int | float,
    ) -> RateLimitDecision:
        return RateLimitDecision(True, 1, 0)


def make_repo() -> RepoRef:
    return RepoRef(
        owner=OWNER,
        name=REPO,
        repo_id=42,
        default_branch="main",
        sha=SHA,
    )


def make_summary() -> RepoSummary:
    return RepoSummary(
        owner=OWNER,
        repo=REPO,
        sha=SHA,
        short_sha=SHORT_SHA,
        schema_versions={"scan": "2.0", "map": "2.1", "brief": "2.2"},
        generated_at=NOW,
        verdict=ReadinessVerdict.FIX_BEFORE_LAUNCH,
        readiness_label="FIX BEFORE LAUNCH",
        finding_count=3,
        severity_counts=SeverityCounts(fix_now=1, fix_soon=1, minor=1),
        lens_scores=LensScores(reliability=87, boundaries=92, architecture=84, ops=78),
        artifact_kinds=list(ArtifactKind),
        incomplete=False,
        warnings=[f"Hostile warning text: {XSS_SCRIPT}"],
    )


def make_job() -> ScanJob:
    return ScanJob(
        job_id=JOB_ID,
        repo=make_repo(),
        status=ScanJobStatus.QUEUED,
        offline=True,
        attempts=1,
        created_at=NOW,
        expires_at=NOW + timedelta(hours=24),
    )


def make_artifacts() -> dict[ArtifactKind, bytes]:
    report = (
        "<!doctype html><html><body><h1>Security report</h1>"
        '<p data-kind="report">Report content</p>'
        f"{XSS_SCRIPT}</body></html>"
    ).encode()
    return {
        ArtifactKind.REPORT_HTML: report,
        ArtifactKind.MAP_HTML: b"<!doctype html><html><body><h1>Map</h1></body></html>",
        ArtifactKind.BRIEF_HTML: b"<!doctype html><html><body><h1>Brief</h1></body></html>",
        ArtifactKind.SCAN_JSON: (
            b'{"schema_version":"2.0","findings":'
            b'[{"id":"f1","severity":"fix_now","title":"Finding"},'
            b'{"id":"f2","severity":"fix_soon","title":"Finding 2"},'
            b'{"id":"f3","severity":"minor","title":"Finding 3"}]}'
        ),
        ArtifactKind.MAP_JSON: b'{"schema_version":"2.1","nodes":[]}',
        ArtifactKind.BRIEF_JSON: b'{"schema_version":"2.2","questions":[]}',
        ArtifactKind.PROMPT_MD: b"# Prompt\n",
        ArtifactKind.BRIEF_MD: b"# Brief\n",
        ArtifactKind.MAP_MMD: b"flowchart TD\n  app --> database\n",
    }


@dataclass(slots=True)
class LiveHarness:
    app: FastAPI
    settings: Settings
    store: MemoryArtifactStore
    origin: str


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
async def live_e2e_server(
    settings: Settings,
) -> Callable[[], contextlib.AbstractAsyncContextManager[LiveHarness]]:
    @contextlib.asynccontextmanager
    async def start() -> AsyncIterator[LiveHarness]:
        port = _free_port()
        origin = f"http://127.0.0.1:{port}"
        active_settings = settings.model_copy(
            update={
                "primary_origin": origin,
                "mcp_allowed_origins": [origin],
                "artifact_ttl_hours": 24,
            }
        )
        job = make_job()
        bundle = ScanBundle(
            job_id=job.job_id,
            repo=job.repo,
            artifacts=make_artifacts(),
            summary=make_summary(),
        )
        store = MemoryArtifactStore(active_settings, clock=lambda: NOW)
        await store.put_bundle(job, bundle)
        app = create_app(active_settings)
        app.state.artifact_store = store
        app.state.github_preflight = FakePreflight(make_repo())
        app.state.scan_intake = FakeIntake(job)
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

        config = uvicorn.Config(
            app,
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
                raise RuntimeError("live e2e server did not start")
            yield LiveHarness(app=app, settings=active_settings, store=store, origin=origin)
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
