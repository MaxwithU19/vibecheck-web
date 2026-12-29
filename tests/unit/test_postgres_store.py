from __future__ import annotations

import asyncio
import hashlib
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import delete, func, inspect, select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.artifacts.postgres import PostgresArtifactStore
from app.cleanup import run_cleanup
from app.config import AppEnv, Settings
from app.db import (
    RepoLatestRow,
    ScanArtifactRow,
    ScanJobRow,
    create_session_factory,
)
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
from app.services.scan_intake import ActiveJobConflict, SqlAlchemyJobRepository

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)


def _normalize_database_url(value: str) -> str:
    if value.startswith("postgresql://"):
        return "postgresql+asyncpg://" + value.removeprefix("postgresql://")
    if value.startswith("postgres://"):
        return "postgresql+asyncpg://" + value.removeprefix("postgres://")
    return value


async def _reset_public_schema(url: str) -> None:
    engine = create_async_engine(url)
    try:
        async with engine.begin() as connection:
            await connection.execute(text("DROP SCHEMA public CASCADE"))
            await connection.execute(text("CREATE SCHEMA public"))
    finally:
        await engine.dispose()


async def _table_names(url: str) -> set[str]:
    engine = create_async_engine(url)
    try:
        async with engine.connect() as connection:
            return set(
                await connection.run_sync(
                    lambda sync_connection: inspect(sync_connection).get_table_names()
                )
            )
    finally:
        await engine.dispose()


def _run_alembic(action: str, revision: str) -> None:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "app" / "migrations"))
    getattr(command, action)(config, revision)


@pytest.fixture
def pg_url(monkeypatch: pytest.MonkeyPatch) -> str:
    raw_url = os.getenv("TEST_DATABASE_URL")
    if not raw_url:
        pytest.skip("TEST_DATABASE_URL is not set")
    url = _normalize_database_url(raw_url)
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("APP_ENV", "test")
    asyncio.run(_reset_public_schema(url))
    _run_alembic("upgrade", "head")
    return url


@pytest.fixture
async def pg_engine(pg_url: str) -> AsyncEngine:
    engine = create_async_engine(pg_url)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
def pg_settings(pg_url: str) -> Settings:
    return Settings(
        app_env=AppEnv.TEST,
        database_url=pg_url,
        _env_file=None,
    )


def make_repo(*, sha: str = "a" * 40) -> RepoRef:
    return RepoRef(
        owner="octocat",
        name="Hello-World",
        repo_id=42,
        default_branch="main",
        sha=sha,
    )


def make_job(
    *,
    sha: str = "a" * 40,
    status: ScanJobStatus = ScanJobStatus.QUEUED,
    created_at: datetime = NOW,
    finished_at: datetime | None = None,
    heartbeat_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> ScanJob:
    return ScanJob(
        job_id=uuid4(),
        repo=make_repo(sha=sha),
        status=status,
        offline=True,
        attempts=1,
        created_at=created_at,
        started_at=created_at if status == ScanJobStatus.RUNNING else None,
        finished_at=finished_at,
        heartbeat_at=heartbeat_at,
        expires_at=expires_at or NOW + timedelta(hours=24),
    )


def make_summary(repo: RepoRef) -> RepoSummary:
    return RepoSummary(
        owner=repo.owner,
        repo=repo.name,
        sha=repo.sha,
        short_sha=repo.short_sha,
        schema_versions={"scan": "2.0", "map": "2.1", "brief": "2.2"},
        generated_at=NOW,
        verdict=ReadinessVerdict.READY,
        readiness_label="READY TO SHIP",
        finding_count=0,
        severity_counts=SeverityCounts(fix_now=0, fix_soon=0, minor=0),
        lens_scores=LensScores(
            reliability=100,
            boundaries=100,
            architecture=100,
            ops=100,
        ),
        artifact_kinds=list(ArtifactKind),
        incomplete=False,
        warnings=[],
    )


def make_bundle(job: ScanJob) -> ScanBundle:
    return ScanBundle(
        job_id=job.job_id,
        repo=job.repo,
        artifacts={kind: f"body:{kind.value}".encode() for kind in ArtifactKind},
        summary=make_summary(job.repo),
    )


@pytest.fixture
def sessions(pg_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return create_session_factory(pg_engine)


def test_migration_upgrade_downgrade_upgrade(pg_url: str) -> None:
    assert {"scan_jobs", "scan_artifacts", "repo_latest"} <= asyncio.run(_table_names(pg_url))

    _run_alembic("downgrade", "base")
    assert not {"scan_jobs", "scan_artifacts", "repo_latest"} & asyncio.run(_table_names(pg_url))

    _run_alembic("upgrade", "head")
    assert {"scan_jobs", "scan_artifacts", "repo_latest"} <= asyncio.run(_table_names(pg_url))


async def test_active_sha_unique_index_and_repository_intake(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    repository = SqlAlchemyJobRepository(sessions)
    first = make_job()
    second = make_job()
    await repository.insert(first)

    with pytest.raises(ActiveJobConflict):
        await repository.insert(second)

    active = await repository.find_active(first.repo.owner, first.repo.name, first.repo.sha)
    assert active is not None
    assert active.job_id == first.job_id

    first_id = first.job_id
    await repository.mark_failed(first_id, "TEST_FAILURE", "Fixed message.", NOW)
    await repository.insert(second)
    failed = await repository.get_job(first_id)
    assert failed is not None
    assert failed.status == ScanJobStatus.FAILED
    second_active = await repository.find_active(
        second.repo.owner, second.repo.name, second.repo.sha
    )
    assert second_active is not None
    assert second_active.job_id == second.job_id


async def test_artifact_round_trip_latest_upsert_and_cascade(
    sessions: async_sessionmaker[AsyncSession],
    pg_settings: Settings,
) -> None:
    store = PostgresArtifactStore(sessions, pg_settings, clock=lambda: NOW)
    repository = SqlAlchemyJobRepository(sessions)
    newer = make_job(
        sha="b" * 40,
        status=ScanJobStatus.COMPLETE,
        created_at=NOW,
        finished_at=NOW + timedelta(seconds=5),
    )
    older = make_job(
        sha="c" * 40,
        status=ScanJobStatus.COMPLETE,
        created_at=NOW - timedelta(hours=1),
        finished_at=NOW - timedelta(hours=1),
    )
    await repository.insert(newer)
    await repository.insert(older)

    await store.put_bundle(newer, make_bundle(newer))
    await store.put_bundle(older, make_bundle(older))

    payload = await store.get_artifact(
        newer.repo.owner,
        newer.repo.name,
        newer.repo.sha,
        ArtifactKind.BRIEF_MD,
    )
    assert payload is not None
    assert payload.body == b"body:brief.md"
    assert payload.etag == hashlib.sha256(b"body:brief.md").hexdigest()

    latest = await store.get_latest_summary(newer.repo.owner, newer.repo.name)
    assert latest is not None
    assert latest.sha == newer.repo.sha

    older_summary = await store.get_summary(older.repo.owner, older.repo.name, older.repo.short_sha)
    assert older_summary is not None
    assert older_summary.sha == older.repo.sha
    assert (await store.get_summary(newer.repo.owner, newer.repo.name, "f" * 7)) is None

    async with sessions() as session:
        await session.execute(delete(ScanJobRow).where(ScanJobRow.job_id == newer.job_id))
        await session.commit()
        artifact_count = await session.scalar(
            select(func.count())
            .select_from(ScanArtifactRow)
            .where(ScanArtifactRow.job_id == newer.job_id)
        )
        latest_count = await session.scalar(
            select(func.count())
            .select_from(RepoLatestRow)
            .where(RepoLatestRow.owner == newer.repo.owner)
            .where(RepoLatestRow.repo == newer.repo.name)
        )
    assert artifact_count == 0
    assert latest_count == 0


async def test_expiry_and_purge_counts(
    sessions: async_sessionmaker[AsyncSession],
    pg_settings: Settings,
) -> None:
    store = PostgresArtifactStore(sessions, pg_settings, clock=lambda: NOW)
    repository = SqlAlchemyJobRepository(sessions)
    expired = make_job(
        status=ScanJobStatus.COMPLETE,
        created_at=NOW - timedelta(hours=1),
        finished_at=NOW - timedelta(hours=1),
        expires_at=NOW - timedelta(seconds=1),
    )
    await repository.insert(expired)
    await store.put_bundle(expired, make_bundle(expired))

    assert (
        await store.get_artifact(
            expired.repo.owner,
            expired.repo.name,
            expired.repo.sha,
            ArtifactKind.REPORT_HTML,
        )
    ) is None
    assert await store.get_latest_summary(expired.repo.owner, expired.repo.name) is None
    assert (
        await store.get_summary(expired.repo.owner, expired.repo.name, expired.repo.short_sha)
        is None
    )
    assert (
        await store.get_completed_job(expired.repo.owner, expired.repo.name, expired.repo.sha)
        is None
    )

    result = await store.purge_expired(NOW)
    assert result.jobs_deleted == 1
    assert result.artifacts_deleted == 9
    assert result.latest_deleted == 1


async def test_cleanup_reaps_worker_lost_and_purges_expired(
    sessions: async_sessionmaker[AsyncSession],
    pg_settings: Settings,
) -> None:
    store = PostgresArtifactStore(sessions, pg_settings, clock=lambda: NOW)
    repository = SqlAlchemyJobRepository(sessions)
    stale = make_job(
        sha="d" * 40,
        status=ScanJobStatus.RUNNING,
        created_at=NOW - timedelta(minutes=10),
        heartbeat_at=NOW - timedelta(minutes=6),
    )
    expired = make_job(
        sha="e" * 40,
        status=ScanJobStatus.COMPLETE,
        created_at=NOW - timedelta(hours=2),
        finished_at=NOW - timedelta(hours=2),
        expires_at=NOW - timedelta(seconds=1),
    )
    await repository.insert(stale)
    await repository.insert(expired)
    await store.put_bundle(expired, make_bundle(expired))

    async with sessions() as session:
        cleanup = await run_cleanup(session, store, NOW)

    assert cleanup.reaped_jobs == 1
    assert cleanup.purge.jobs_deleted == 1
    reaped = await repository.get_job(stale.job_id)
    assert reaped is not None
    assert reaped.status == ScanJobStatus.FAILED
    assert reaped.error_code == "WORKER_LOST"
    assert reaped.finished_at == NOW
