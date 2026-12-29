from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from fastapi import FastAPI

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
from app.routes.mcp import router as mcp_router
from app.security.rate_limit import RateLimitDecision

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
OWNER = "octocat"
REPO = "Hello-World"
SHA = "a" * 40
SHORT_SHA = SHA[:7]
REPO_URL = "https://github.com/octocat/Hello-World"
JOB_ID = UUID("00000000-0000-4000-8000-000000000123")

DEFAULT_SCAN = {
    "schema_version": "2.0",
    "summary": {"total": 3, "fix_now": 1, "fix_soon": 1, "minor": 1},
    "findings": [
        {
            "id": "f1",
            "severity": "fix_now",
            "title": "Hardcoded secret",
            "file": "app.py",
            "snippet": "SECRET = 'x'",
        },
        {
            "id": "f2",
            "severity": "fix_soon",
            "title": "Unbounded query",
            "file": "db.py",
            "snippet": "SELECT * FROM users",
        },
        {
            "id": "f3",
            "severity": "minor",
            "title": "Verbose logging",
            "file": "log.py",
            "snippet": "log.info(payload)",
        },
    ],
}

DEFAULT_MAP = {
    "schema_version": "2.1",
    "nodes": [
        {
            "id": "node-route",
            "kind": "route",
            "label": "GET /api/users",
            "file": "app/routes/users.py",
            "line": 10,
            "finding_ids": ["f1"],
        },
        {
            "id": "node-service",
            "kind": "function",
            "label": "load_user",
            "file": "app/services/users.py",
            "line": 20,
            "finding_ids": ["f2"],
        },
        {
            "id": "node-db",
            "kind": "function",
            "label": "query_user",
            "file": "app/db.py",
            "line": 30,
            "finding_ids": [],
        },
    ],
    "edges": [
        {
            "id": "e1",
            "source": "node-route",
            "target": "node-service",
            "kind": "call",
        },
        {
            "id": "e2",
            "source": "node-service",
            "target": "node-db",
            "kind": "call",
        },
    ],
    "flows": [
        {
            "id": "flow-users",
            "entry": "node-route",
            "exit": "node-db",
            "path": "/api/users",
            "steps": ["node-route", "node-service", "node-db"],
            "finding_ids": ["f1"],
        }
    ],
    "clusters": [{"id": "cluster-api", "label": "API", "members": ["node-route"]}],
}

DEFAULT_BRIEF = {
    "schema_version": "2.2",
    "mode": "overview",
    "overview": "A small example service.",
    "questions": [
        {"id": "q1", "question": "How is auth enforced?", "what_it_tests": "boundaries"},
        {"id": "q2", "question": "Where are secrets loaded?", "what_it_tests": "reliability"},
        {"id": "q3", "question": "How is the DB bounded?", "what_it_tests": "architecture"},
    ],
    "reading_tour": [
        {"step": 1, "file": "app.py", "why_read_first": "entry point"},
        {"step": 2, "file": "db.py", "why_read_first": "storage"},
    ],
    "flows": [{"id": "flow-users", "title": "User lookup"}],
    "mermaid": "flowchart TD\n  A --> B",
    "warnings": ["Example warning"],
}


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
        verdict=ReadinessVerdict.READY,
        readiness_label="READY TO SHIP",
        finding_count=3,
        severity_counts=SeverityCounts(fix_now=1, fix_soon=1, minor=1),
        lens_scores=LensScores(reliability=80, boundaries=80, architecture=80, ops=80),
        artifact_kinds=list(ArtifactKind),
        incomplete=False,
        warnings=[],
    )


def make_job(status: ScanJobStatus = ScanJobStatus.COMPLETE) -> ScanJob:
    return ScanJob(
        job_id=JOB_ID,
        repo=make_repo(),
        status=status,
        offline=True,
        attempts=1,
        created_at=NOW,
        finished_at=NOW if status is ScanJobStatus.COMPLETE else None,
        expires_at=NOW + timedelta(hours=24),
    )


def default_artifacts(
    *,
    scan: dict[str, Any] | None = None,
    graph: dict[str, Any] | None = None,
    brief: dict[str, Any] | None = None,
) -> dict[ArtifactKind, bytes]:
    return {
        ArtifactKind.REPORT_HTML: b"<html>report</html>",
        ArtifactKind.MAP_HTML: b"<html>map</html>",
        ArtifactKind.BRIEF_HTML: b"<html>brief</html>",
        ArtifactKind.SCAN_JSON: json.dumps(scan or DEFAULT_SCAN).encode("utf-8"),
        ArtifactKind.MAP_JSON: json.dumps(graph or DEFAULT_MAP).encode("utf-8"),
        ArtifactKind.BRIEF_JSON: json.dumps(brief or DEFAULT_BRIEF).encode("utf-8"),
        ArtifactKind.PROMPT_MD: b"# prompt",
        ArtifactKind.BRIEF_MD: b"# brief",
        ArtifactKind.MAP_MMD: b"flowchart TD\n  A --> B",
    }


async def make_store(
    settings: Settings,
    *,
    artifacts: dict[ArtifactKind, bytes] | None = None,
) -> MemoryArtifactStore:
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    job = make_job()
    await store.put_bundle(
        job,
        ScanBundle(
            job_id=job.job_id,
            repo=job.repo,
            summary=make_summary(),
            artifacts=artifacts or default_artifacts(),
        ),
    )
    return store


class FakePreflight:
    def __init__(self, repo: RepoRef | None = None, error: Exception | None = None) -> None:
        self.repo = repo or make_repo()
        self.error = error
        self.calls = 0

    async def resolve(self, owner: str, name: str) -> RepoRef:
        self.calls += 1
        if self.error is not None:
            raise self.error
        assert owner == self.repo.owner and name == self.repo.name
        return self.repo


class FakeIntake:
    def __init__(self, disposition: str = "coalesced") -> None:
        self.disposition = disposition
        self.calls = 0

    async def prepare(self, repo: RepoRef, ip_hash: str) -> ScanIntakeResult:
        self.calls += 1
        job = make_job(ScanJobStatus.QUEUED)
        return ScanIntakeResult(
            disposition=self.disposition,
            job=job,
            result_url=f"/r/{OWNER}/{REPO}/{SHORT_SHA}",
        )


class FakeLimiter:
    def __init__(self, decision: RateLimitDecision | None = None) -> None:
        self.decision = decision or RateLimitDecision(True, 59, 0)
        self.calls = 0
        self.ip_hashes: list[str] = []

    async def allow(
        self,
        scope: str,
        ip_hash: str,
        limit: int,
        window_seconds: int | float,
    ) -> RateLimitDecision:
        self.calls += 1
        self.ip_hashes.append(ip_hash)
        assert scope == "mcp"
        assert limit >= 1
        assert window_seconds == 60
        return self.decision


def make_app(
    settings: Settings,
    *,
    store: Any = None,
    preflight: Any = None,
    intake: Any = None,
    limiter: Any = None,
) -> FastAPI:
    app = create_app(settings, [mcp_router])
    app.state.artifact_store = store
    app.state.github_preflight = preflight
    app.state.scan_intake = intake
    app.state.mcp_rate_limiter = limiter
    return app
