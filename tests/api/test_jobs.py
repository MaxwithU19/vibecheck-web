from __future__ import annotations

import asyncio
import hashlib
import hmac
from datetime import UTC, datetime, timedelta
from uuid import UUID

import fakeredis.aioredis
import httpx

from app.artifacts.memory import MemoryArtifactStore
from app.config import Settings
from app.factory import create_app
from app.models import (
    RepoRef,
    ScanIntakeResult,
    ScanJob,
    ScanJobStatus,
    ScanQueueMessage,
)
from app.routes.jobs import router as jobs_router
from app.security.coalesce import ScanCoalescer
from app.security.rate_limit import SlidingWindowLimiter
from app.services.scan_intake import ActiveJobConflict, ScanIntake

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
JOB_ID = UUID("00000000-0000-4000-8000-000000000001")
REPO = RepoRef(
    owner="octocat",
    name="Hello-World",
    repo_id=42,
    default_branch="main",
    sha="a" * 40,
)
SCAN_URL = "https://github.com/octocat/Hello-World"


def make_job(status: ScanJobStatus = ScanJobStatus.QUEUED) -> ScanJob:
    return ScanJob(
        job_id=JOB_ID,
        repo=REPO,
        status=status,
        offline=True,
        attempts=1,
        created_at=NOW,
        started_at=NOW if status is not ScanJobStatus.QUEUED else None,
        finished_at=NOW if status is ScanJobStatus.COMPLETE else None,
        heartbeat_at=NOW if status is ScanJobStatus.RUNNING else None,
        expires_at=NOW + timedelta(hours=24),
    )


class MemoryJobRepository:
    def __init__(self, job: ScanJob | None = None) -> None:
        self.jobs: dict[UUID, ScanJob] = {}
        self.active: dict[tuple[str, str, str], ScanJob] = {}
        self.completed: dict[tuple[str, str, str], ScanJob] = {}
        self.insert_calls = 0
        if job is not None:
            self.jobs[job.job_id] = job
            if job.status in {ScanJobStatus.QUEUED, ScanJobStatus.RUNNING}:
                self.active[(job.repo.owner, job.repo.name, job.repo.sha)] = job
            if job.status is ScanJobStatus.COMPLETE:
                self.completed[(job.repo.owner, job.repo.name, job.repo.sha)] = job

    async def find_active(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        return self.active.get((owner, repo, sha))

    async def find_completed(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        return self.completed.get((owner, repo, sha))

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        try:
            return self.jobs.get(UUID(str(job_id)))
        except ValueError:
            return None

    async def insert(self, job: ScanJob) -> None:
        self.insert_calls += 1
        key = (job.repo.owner, job.repo.name, job.repo.sha)
        if key in self.active:
            raise ActiveJobConflict()
        self.jobs[job.job_id] = job
        self.active[key] = job

    async def mark_failed(
        self,
        job_id: UUID,
        error_code: str,
        error_message: str,
        finished_at: datetime,
    ) -> None:
        job = self.jobs[job_id]
        failed = job.model_copy(
            update={
                "status": ScanJobStatus.FAILED,
                "error_code": error_code,
                "error_message": error_message,
                "finished_at": finished_at,
            }
        )
        self.jobs[job_id] = failed
        self.active.pop((job.repo.owner, job.repo.name, job.repo.sha), None)


class MemoryQueue:
    def __init__(self) -> None:
        self.messages: list[ScanQueueMessage] = []

    async def enqueue(self, message: ScanQueueMessage) -> None:
        self.messages.append(message)


class RecordingPreflight:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def resolve(self, owner: str, name: str) -> RepoRef:
        self.calls.append((owner, name))
        return REPO


class FakeIntake:
    def __init__(self, result: ScanIntakeResult) -> None:
        self.result = result
        self.calls: list[tuple[RepoRef, str]] = []

    async def prepare(self, repo: RepoRef, ip_hash: str) -> ScanIntakeResult:
        self.calls.append((repo, ip_hash))
        return self.result


def app_for(
    settings: Settings,
    *,
    intake: object,
    preflight: object,
    repository: MemoryJobRepository,
) -> object:
    app = create_app(settings, extra_routers=[jobs_router])
    app.state.scan_intake = intake
    app.state.github_preflight = preflight
    app.state.job_repository = repository
    return app


async def test_ten_concurrent_scan_requests_coalesce_to_one_job(
    settings: Settings,
) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    repository = MemoryJobRepository()
    queue = MemoryQueue()
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    limiter = SlidingWindowLimiter(redis)
    intake = ScanIntake(
        settings=settings,
        artifact_store=store,
        coalescer=ScanCoalescer(redis),
        limiter=limiter,
        queue=queue,
        job_repository=repository,
        redis=redis,
        clock=lambda: NOW,
        fresh_rate_limit=100,
    )
    preflight = RecordingPreflight()
    app = app_for(
        settings,
        intake=intake,
        preflight=preflight,
        repository=repository,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("203.0.113.10", 1234)),
        base_url="http://test",
    ) as client:
        responses = await asyncio.gather(
            *(client.post("/api/scans", json={"repo_url": SCAN_URL}) for _ in range(10))
        )

    assert {response.status_code for response in responses} == {202}
    job_ids = {response.json()["job_id"] for response in responses}
    assert len(job_ids) == 1
    assert len(queue.messages) == 1
    assert repository.insert_calls == 1
    expected_ip_hash = hmac.new(
        settings.ip_hash_secret.encode(),
        b"203.0.113.10",
        hashlib.sha256,
    ).hexdigest()
    assert await limiter.count("scan", expected_ip_hash) == 1
    assert len(preflight.calls) == 10
    payload = responses[0].json()
    assert set(payload) == {"job_id", "status", "result_url", "events_url"}
    assert payload["status"] == "queued"
    assert payload["result_url"] == "/r/octocat/Hello-World/aaaaaaa"
    assert payload["events_url"] == f"/api/jobs/{payload['job_id']}/events"
    assert responses[0].headers["location"] == f"/jobs/{payload['job_id']}"
    assert responses[0].headers["cache-control"] == "no-store"
    await redis.aclose()


async def test_cached_scan_returns_200_without_location(settings: Settings) -> None:
    cached = make_job(ScanJobStatus.COMPLETE)
    result = ScanIntakeResult(
        disposition="cached",
        job=cached,
        result_url="/r/octocat/Hello-World/aaaaaaa",
    )
    app = app_for(
        settings,
        intake=FakeIntake(result),
        preflight=RecordingPreflight(),
        repository=MemoryJobRepository(cached),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.post("/api/scans", json={"repo_url": SCAN_URL})

    assert response.status_code == 200
    assert response.json()["status"] == "complete"
    assert "location" not in response.headers
    assert response.headers["cache-control"] == "no-store"


async def test_forwarded_client_ip_is_hashed_before_rate_accounting(
    settings: Settings,
) -> None:
    queued = make_job()
    intake = FakeIntake(
        ScanIntakeResult(
            disposition="queued",
            job=queued,
            result_url="/r/octocat/Hello-World/aaaaaaa",
        )
    )
    app = app_for(
        settings,
        intake=intake,
        preflight=RecordingPreflight(),
        repository=MemoryJobRepository(queued),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.post(
            "/api/scans",
            headers={"X-Forwarded-For": "203.0.113.5"},
            json={"repo_url": SCAN_URL},
        )

    expected = hmac.new(
        settings.ip_hash_secret.encode(),
        b"203.0.113.5",
        hashlib.sha256,
    ).hexdigest()
    assert response.status_code == 202
    assert intake.calls[0][1] == expected
    assert "203.0.113.5" not in intake.calls[0][1]


async def test_invalid_json_and_invalid_repo_are_400(settings: Settings) -> None:
    intake = FakeIntake(
        ScanIntakeResult(
            disposition="queued",
            job=make_job(),
            result_url="/r/octocat/Hello-World/aaaaaaa",
        )
    )
    preflight = RecordingPreflight()
    app = app_for(
        settings,
        intake=intake,
        preflight=preflight,
        repository=MemoryJobRepository(make_job()),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        malformed = await client.post(
            "/api/scans",
            content=b"{",
            headers={"content-type": "application/json"},
        )
        invalid_url = await client.post(
            "/api/scans",
            json={"repo_url": "https://example.com/evil/repo"},
        )

    assert malformed.status_code == 400
    assert malformed.json()["error"]["code"] == "INVALID_REQUEST"
    assert invalid_url.status_code == 400
    assert invalid_url.json()["error"]["code"] == "INVALID_REPO_URL"
    assert preflight.calls == []
    assert intake.calls == []


async def test_oversized_scan_request_is_413(settings: Settings) -> None:
    app = app_for(
        settings,
        intake=FakeIntake(
            ScanIntakeResult(
                disposition="queued",
                job=make_job(),
                result_url="/r/octocat/Hello-World/aaaaaaa",
            )
        ),
        preflight=RecordingPreflight(),
        repository=MemoryJobRepository(make_job()),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.post(
            "/api/scans",
            content=b"{" + b" " * 20_000 + b"}",
            headers={"content-type": "application/json"},
        )

    assert response.status_code == 413
    assert response.json()["error"]["code"] == "REQUEST_TOO_LARGE"


async def test_completed_job_page_redirects_to_viewer(settings: Settings) -> None:
    completed = make_job(ScanJobStatus.COMPLETE)
    app = app_for(
        settings,
        intake=FakeIntake(
            ScanIntakeResult(
                disposition="cached",
                job=completed,
                result_url="/r/octocat/Hello-World/aaaaaaa",
            )
        ),
        preflight=RecordingPreflight(),
        repository=MemoryJobRepository(completed),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
        follow_redirects=False,
    ) as client:
        response = await client.get(f"/jobs/{JOB_ID}")

    assert response.status_code == 303
    assert response.headers["location"] == "/r/octocat/Hello-World/aaaaaaa"
    assert response.headers["cache-control"] == "no-store"


async def test_running_job_page_renders_minimal_fallback(settings: Settings) -> None:
    running = make_job(ScanJobStatus.RUNNING)
    app = app_for(
        settings,
        intake=FakeIntake(
            ScanIntakeResult(
                disposition="queued",
                job=running,
                result_url="/r/octocat/Hello-World/aaaaaaa",
            )
        ),
        preflight=RecordingPreflight(),
        repository=MemoryJobRepository(running),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get(f"/jobs/{JOB_ID}")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    assert "Hello-World" in response.text
    assert "running" in response.text
    assert f"/api/jobs/{JOB_ID}/events" in response.text


async def test_unknown_and_malformed_job_ids_return_404(settings: Settings) -> None:
    app = app_for(
        settings,
        intake=FakeIntake(
            ScanIntakeResult(
                disposition="queued",
                job=make_job(),
                result_url="/r/octocat/Hello-World/aaaaaaa",
            )
        ),
        preflight=RecordingPreflight(),
        repository=MemoryJobRepository(),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        unknown = await client.get("/jobs/00000000-0000-4000-8000-000000000099")
        malformed = await client.get("/jobs/not-a-uuid")

    assert unknown.status_code == 404
    assert malformed.status_code == 404
