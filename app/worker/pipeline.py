from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from uuid import UUID

from app.artifacts.base import ArtifactStore
from app.executor.base import ScanExecutionError, ScanExecutor
from app.models import (
    ArtifactKind,
    ExecutionResult,
    ScanBundle,
    ScanJob,
    ScanJobStatus,
    ScanQueueMessage,
    ScanStage,
)
from app.security.coalesce import ScanCoalescer
from app.sse import JobEventPublisher

logger = logging.getLogger("vibecheck.worker")

_INFLIGHT_TTL_SECONDS = 70
_DEFAULT_HEARTBEAT_SECONDS = 20.0


class WorkerJobRepository(Protocol):
    async def get_job(self, job_id: UUID | str) -> ScanJob | None: ...

    async def mark_running(
        self,
        job_id: UUID,
        started_at: datetime,
        heartbeat_at: datetime,
    ) -> ScanJob | None: ...

    async def mark_heartbeat(self, job_id: UUID, timestamp: datetime) -> None: ...

    async def mark_failed(
        self,
        job_id: UUID,
        error_code: str,
        error_message: str,
        finished_at: datetime,
    ) -> None: ...


def _inflight_key(job_id: UUID) -> str:
    return f"queue:inflight:{job_id}"


def _result_url(owner: str, repo: str, short_sha: str) -> str:
    return f"/r/{owner}/{repo}/{short_sha}"


def _summary_url(owner: str, repo: str, short_sha: str) -> str:
    return f"/api/r/{owner}/{repo}/{short_sha}/summary.json"


def _terminal_data(message: ScanQueueMessage) -> dict[str, Any]:
    repo = message.request.repo
    result_url = _result_url(repo.owner, repo.name, repo.short_sha)
    return {
        "result_url": result_url,
        "summary_url": _summary_url(repo.owner, repo.name, repo.short_sha),
        "artifact_kinds": [kind.value for kind in ArtifactKind],
    }


def _failure_data(code: str, message: str) -> dict[str, Any]:
    return {"code": code, "message": message, "retryable": False}


def _failed_result(
    message: ScanQueueMessage,
    *,
    code: str,
    detail: str,
) -> ExecutionResult:
    return ExecutionResult(
        job_id=message.job_id,
        status=ScanJobStatus.FAILED,
        repo=message.request.repo,
        duration_ms=0,
        error_code=code,
        error_message=detail,
    )


def _synthetic_job(message: ScanQueueMessage, now: datetime) -> ScanJob:
    return ScanJob(
        job_id=message.job_id,
        repo=message.request.repo,
        status=ScanJobStatus.QUEUED,
        offline=message.request.offline,
        attempts=1,
        created_at=now,
        expires_at=now + timedelta(hours=24),
    )


async def run_scan_job(
    message: ScanQueueMessage,
    executor: ScanExecutor,
    store: ArtifactStore,
    publisher: JobEventPublisher,
    *,
    job_repository: WorkerJobRepository | None = None,
    coalescer: ScanCoalescer | None = None,
    lock_ttl_seconds: int = 180,
    heartbeat_interval: float = _DEFAULT_HEARTBEAT_SECONDS,
    worker_id: str | None = None,
    clock: Callable[[], datetime] | None = None,
) -> ExecutionResult:
    now = clock or (lambda: datetime.now(UTC))
    worker_token = worker_id or f"worker-{message.job_id}"
    job = _synthetic_job(message, now())

    if job_repository is not None:
        stored_job = await job_repository.get_job(message.job_id)
        if stored_job is None:
            return _failed_result(
                message,
                code="JOB_NOT_FOUND",
                detail="Scan job was not found.",
            )
        if (
            stored_job.repo != message.request.repo
            or stored_job.offline != message.request.offline
        ):
            result = _failed_result(
                message,
                code="JOB_MESSAGE_MISMATCH",
                detail="Scan job does not match the queued request.",
            )
            await _finish_failure(
                result,
                publisher,
                job_repository,
                now(),
            )
            return result
        if stored_job.status in {ScanJobStatus.COMPLETE, ScanJobStatus.FAILED}:
            return await _existing_terminal_result(
                stored_job,
                message,
                store,
                publisher,
            )
        job = stored_job
        running = await job_repository.mark_running(
            message.job_id,
            stored_job.started_at or now(),
            now(),
        )
        if running is None:
            return _failed_result(
                message,
                code="JOB_NOT_FOUND",
                detail="Scan job was not found.",
            )
        job = running

    heartbeat_stop = asyncio.Event()
    heartbeat_task: asyncio.Task[None] | None = None
    terminal = False

    async def touch_runtime() -> None:
        await publisher.redis.set(
            _inflight_key(message.job_id),
            worker_token,
            ex=_INFLIGHT_TTL_SECONDS,
        )
        if coalescer is not None:
            await coalescer.renew(
                message.request.repo.owner,
                message.request.repo.name,
                message.request.repo.sha,
                message.job_id,
                lock_ttl_seconds,
            )
        if job_repository is not None:
            await job_repository.mark_heartbeat(message.job_id, now())

    async def heartbeat_loop() -> None:
        while not heartbeat_stop.is_set():
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(heartbeat_stop.wait(), timeout=heartbeat_interval)
                return
            try:
                await touch_runtime()
            except Exception:
                logger.warning(
                    "worker heartbeat failed",
                    extra={"job_id": str(message.job_id)},
                )

    async def progress_cb(stage: ScanStage, data: dict[str, Any]) -> None:
        stage_value = ScanStage(stage)
        if stage_value in {ScanStage.PREFLIGHT, ScanStage.COMPLETE, ScanStage.FAILED}:
            return
        await publisher.publish(stage_value, dict(data), status=ScanJobStatus.RUNNING)
        if coalescer is not None:
            await coalescer.renew(
                message.request.repo.owner,
                message.request.repo.name,
                message.request.repo.sha,
                message.job_id,
                lock_ttl_seconds,
            )

    try:
        await touch_runtime()
        heartbeat_task = asyncio.create_task(heartbeat_loop())
        try:
            result = await executor.execute_scan(message.request, progress_cb)
        except asyncio.CancelledError:
            raise
        except ScanExecutionError as error:
            result = _failed_result(
                message,
                code=error.code,
                detail=error.message,
            )
        except Exception:
            logger.exception(
                "scan executor failed unexpectedly",
                extra={"job_id": str(message.job_id)},
            )
            result = _failed_result(
                message,
                code="SCAN_FAILED",
                detail="Scan failed.",
            )

        terminal = True
        if result.status is ScanJobStatus.FAILED:
            await _finish_failure(
                result,
                publisher,
                job_repository,
                now(),
            )
            return result

        finished_at = now()
        complete_job = job.model_copy(
            update={
                "status": ScanJobStatus.COMPLETE,
                "started_at": job.started_at or finished_at,
                "finished_at": finished_at,
                "heartbeat_at": finished_at,
                "error_code": None,
                "error_message": None,
            }
        )
        bundle = ScanBundle(
            job_id=message.job_id,
            repo=message.request.repo,
            artifacts=result.artifacts,
            summary=result.summary,
        )
        try:
            await store.put_bundle(complete_job, bundle)
        except Exception:
            logger.exception(
                "scan bundle persistence failed",
                extra={"job_id": str(message.job_id)},
            )
            failed = _failed_result(
                message,
                code="SCAN_STORAGE_FAILED",
                detail="Scan result could not be saved.",
            )
            await _finish_failure(
                failed,
                publisher,
                job_repository,
                now(),
            )
            return failed

        try:
            await publisher.publish(
                ScanStage.COMPLETE,
                _terminal_data(message),
                status=ScanJobStatus.COMPLETE,
            )
        except Exception:
            logger.exception(
                "complete event publication failed",
                extra={"job_id": str(message.job_id)},
            )
        return result
    except asyncio.CancelledError:
        raise
    finally:
        heartbeat_stop.set()
        if heartbeat_task is not None:
            heartbeat_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await heartbeat_task
        with contextlib.suppress(Exception):
            await publisher.redis.delete(_inflight_key(message.job_id))
        if terminal and coalescer is not None:
            with contextlib.suppress(Exception):
                await coalescer.release(
                    message.request.repo.owner,
                    message.request.repo.name,
                    message.request.repo.sha,
                    message.job_id,
                )


async def _finish_failure(
    result: ExecutionResult,
    publisher: JobEventPublisher,
    job_repository: WorkerJobRepository | None,
    finished_at: datetime,
) -> None:
    code = result.error_code or "SCAN_FAILED"
    detail = result.error_message or "Scan failed."
    if job_repository is not None:
        await job_repository.mark_failed(
            result.job_id,
            code,
            detail,
            finished_at,
        )
    with contextlib.suppress(Exception):
        await publisher.publish(
            ScanStage.FAILED,
            _failure_data(code, detail),
            status=ScanJobStatus.FAILED,
        )


async def _existing_terminal_result(
    job: ScanJob,
    message: ScanQueueMessage,
    store: ArtifactStore,
    publisher: JobEventPublisher,
) -> ExecutionResult:
    if job.status is ScanJobStatus.FAILED:
        return _failed_result(
            message,
            code=job.error_code or "SCAN_FAILED",
            detail=job.error_message or "Scan failed.",
        )
    summary = await store.get_latest_summary(job.repo.owner, job.repo.name)
    artifacts: dict[ArtifactKind, bytes] = {}
    for kind in ArtifactKind:
        artifact = await store.get_artifact(
            job.repo.owner,
            job.repo.name,
            job.repo.sha,
            kind,
        )
        if artifact is not None:
            artifacts[kind] = artifact.body
    if (
        summary is not None
        and summary.sha == job.repo.sha
        and set(artifacts) == set(ArtifactKind)
    ):
        return ExecutionResult(
            job_id=job.job_id,
            status=ScanJobStatus.COMPLETE,
            repo=job.repo,
            artifacts=artifacts,
            summary=summary,
            duration_ms=0,
        )

    state = await publisher.get_state()
    if state is not None and state.status is ScanJobStatus.FAILED and state.events:
        failure = state.events[-1].data
        return _failed_result(
            message,
            code=str(failure.get("code", "SCAN_FAILED")),
            detail=str(failure.get("message", "Scan failed.")),
        )
    return _failed_result(
        message,
        code="JOB_ALREADY_TERMINAL",
        detail="Scan job is already complete.",
    )
