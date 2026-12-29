from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.sql import Update

from app.artifacts.base import PurgeResult
from app.cleanup import CleanupResult, run_cleanup
from app.db import ScanJobRow

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)


class FakeResult:
    rowcount = 2


class FakeSession:
    def __init__(self) -> None:
        self.statements: list[object] = []
        self.committed = False

    async def execute(self, statement: object) -> FakeResult:
        self.statements.append(statement)
        return FakeResult()

    async def commit(self) -> None:
        self.committed = True


class FakeStore:
    def __init__(self) -> None:
        self.purged_at: datetime | None = None

    async def purge_expired(self, now: datetime) -> PurgeResult:
        self.purged_at = now
        return PurgeResult(jobs_deleted=3, artifacts_deleted=4, latest_deleted=1)


async def test_cleanup_reaps_stale_running_jobs_then_purges_expired() -> None:
    session = FakeSession()
    store = FakeStore()

    result = await run_cleanup(session, store, NOW)

    assert result == CleanupResult(
        reaped_jobs=4,
        purge=PurgeResult(jobs_deleted=3, artifacts_deleted=4, latest_deleted=1),
    )
    assert session.committed is True
    assert store.purged_at == NOW
    assert len(session.statements) == 2
    running_statement = session.statements[0]
    assert isinstance(running_statement, Update)
    assert running_statement.table.name == ScanJobRow.__tablename__
    values = running_statement.compile().params
    assert "WORKER_LOST" in values.values()
    assert "failed" in values.values()
    assert values["heartbeat_at_1"] == datetime(2026, 12, 29, 11, 55, tzinfo=UTC)
    queued_statement = session.statements[1]
    assert isinstance(queued_statement, Update)
    queued_values = queued_statement.compile().params
    assert "WORKER_LOST" in queued_values.values()
    assert queued_values["created_at_1"] == datetime(2026, 12, 29, 11, 50, tzinfo=UTC)
