from __future__ import annotations

import os
import socket
from typing import Any

from redis.asyncio import Redis

from app.artifacts.postgres import PostgresArtifactStore
from app.config import Settings, get_settings
from app.db import create_engine, create_session_factory
from app.executor.subprocess import SubprocessScanExecutor
from app.logging import configure_logging
from app.models import ScanQueueMessage
from app.queue.taskiq import SCAN_TASK_NAME, build_scan_broker
from app.security.coalesce import ScanCoalescer
from app.sse import JobEventPublisher
from app.worker.pipeline import run_scan_job
from app.worker.repository import SqlAlchemyWorkerJobRepository

settings = get_settings()
configure_logging(settings)
broker = build_scan_broker(settings)


async def _execute_payload(settings: Settings, payload: dict[str, Any]) -> dict[str, Any]:
    message = ScanQueueMessage.model_validate(payload)
    redis = Redis.from_url(settings.redis_url, decode_responses=False)
    engine = create_engine(settings)
    session_factory = create_session_factory(engine)
    store = PostgresArtifactStore(session_factory, settings)
    publisher = JobEventPublisher(
        redis,
        message.job_id,
        ttl_seconds=settings.artifact_ttl_hours * 3600,
    )
    coalescer = ScanCoalescer(redis)
    try:
        result = await run_scan_job(
            message,
            SubprocessScanExecutor(settings),
            store,
            publisher,
            job_repository=SqlAlchemyWorkerJobRepository(session_factory),
            coalescer=coalescer,
            lock_ttl_seconds=settings.scan_lock_ttl_seconds,
            heartbeat_interval=20.0,
            worker_id=f"{socket.gethostname()}:{os.getpid()}:{message.job_id}",
        )
        return {"job_id": str(result.job_id), "status": result.status.value}
    finally:
        await redis.aclose()
        await engine.dispose()


@broker.task(task_name=SCAN_TASK_NAME)
async def execute_scan(payload: dict[str, Any]) -> dict[str, Any]:
    return await _execute_payload(settings, payload)
