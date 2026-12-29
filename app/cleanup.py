from __future__ import annotations

import asyncio
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.artifacts.base import ArtifactStore, PurgeResult
from app.artifacts.postgres import PostgresArtifactStore
from app.config import get_settings
from app.db import ScanJobRow, create_engine, create_session_factory
from app.logging import configure_logging


@dataclass(frozen=True, slots=True)
class CleanupResult:
    reaped_jobs: int
    purge: PurgeResult


async def run_cleanup(
    session: AsyncSession,
    store: ArtifactStore,
    now: datetime,
) -> CleanupResult:
    cutoff = now - timedelta(minutes=5)
    result = await session.execute(
        update(ScanJobRow)
        .where(
            ScanJobRow.status == "running",
            ScanJobRow.heartbeat_at < cutoff,
        )
        .values(
            status="failed",
            error_code="WORKER_LOST",
            error_message="Worker heartbeat was lost.",
            finished_at=now,
        )
    )
    queued_cutoff = now - timedelta(minutes=10)
    queued_result = await session.execute(
        update(ScanJobRow)
        .where(
            ScanJobRow.status == "queued",
            ScanJobRow.created_at < queued_cutoff,
        )
        .values(
            status="failed",
            error_code="WORKER_LOST",
            error_message="Queued scan was never picked up by a worker.",
            finished_at=now,
        )
    )
    await session.commit()
    purge = await store.purge_expired(now)
    return CleanupResult(
        reaped_jobs=max(0, (result.rowcount or 0) + (queued_result.rowcount or 0)),
        purge=purge,
    )


async def _main() -> None:
    settings = get_settings()
    configure_logging(settings)
    engine = create_engine(settings)
    session_factory = create_session_factory(engine)
    store = PostgresArtifactStore(session_factory, settings)
    try:
        async with session_factory() as session:
            result = await run_cleanup(session, store, datetime.now(UTC))
        print(
            json.dumps(
                {
                    "reaped_jobs": result.reaped_jobs,
                    "purge": asdict(result.purge),
                },
                separators=(",", ":"),
            )
        )
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(_main())
