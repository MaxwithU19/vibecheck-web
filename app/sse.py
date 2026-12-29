from __future__ import annotations

import asyncio
import contextlib
import inspect
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from redis.exceptions import WatchError

from app.models import (
    ArtifactKind,
    JobEvent,
    JobState,
    ScanJob,
    ScanJobStatus,
    ScanStage,
)

DEFAULT_STATE_TTL_SECONDS = 24 * 60 * 60
_MAX_RETAINED_EVENTS = 64


def state_key(job_id: UUID) -> str:
    return f"job:state:{job_id}"


def channel_name(job_id: UUID) -> str:
    return f"sse:job:{job_id}"


def _default_status(stage: ScanStage) -> ScanJobStatus:
    if stage is ScanStage.PREFLIGHT:
        return ScanJobStatus.QUEUED
    if stage is ScanStage.COMPLETE:
        return ScanJobStatus.COMPLETE
    if stage is ScanStage.FAILED:
        return ScanJobStatus.FAILED
    return ScanJobStatus.RUNNING


class JobEventPublisher:
    def __init__(
        self,
        redis: Any,
        job_id: UUID,
        *,
        ttl_seconds: int = DEFAULT_STATE_TTL_SECONDS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if ttl_seconds < 1:
            raise ValueError("ttl_seconds must be positive")
        self.redis = redis
        self.job_id = job_id
        self.ttl_seconds = ttl_seconds
        self._clock = clock or (lambda: datetime.now(UTC))

    async def get_state(self) -> JobState | None:
        raw = await self.redis.get(state_key(self.job_id))
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return JobState.model_validate_json(raw)

    async def publish(
        self,
        stage: ScanStage | str,
        data: dict[str, Any] | None = None,
        *,
        status: ScanJobStatus | None = None,
    ) -> JobEvent:
        stage_value = ScanStage(stage)
        payload = dict(data or {})
        target_status = status or _default_status(stage_value)
        key = state_key(self.job_id)

        for attempt in range(20):
            try:
                async with self.redis.pipeline(transaction=True) as pipeline:
                    await pipeline.watch(key)
                    raw = await pipeline.get(key)
                    previous = self._decode_state(raw)
                    seq = (previous.seq if previous is not None else 0) + 1
                    now = self._clock()
                    event = JobEvent(event=stage_value, data=payload, seq=seq, ts=now)
                    prior_events = previous.events if previous is not None else []
                    events = [*prior_events, event][-_MAX_RETAINED_EVENTS:]
                    state = JobState(
                        job_id=self.job_id,
                        status=target_status,
                        seq=seq,
                        events=events,
                        updated_at=now,
                    )
                    pipeline.multi()
                    pipeline.set(key, state.model_dump_json(), ex=self.ttl_seconds)
                    await pipeline.execute()
                    break
            except WatchError:
                if attempt == 19:
                    raise
                await asyncio.sleep(min(0.002 * (attempt + 1), 0.02))

        await self.redis.publish(channel_name(self.job_id), event.model_dump_json())
        return event

    @staticmethod
    def _decode_state(raw: object) -> JobState | None:
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        if not isinstance(raw, str):
            raise ValueError("stored job state is not text")
        return JobState.model_validate_json(raw)


def parse_last_event_id(value: str | None) -> int:
    if value is None:
        return 0
    candidate = value.strip()
    if not candidate.isdigit():
        return 0
    return int(candidate)


def format_sse_frame(event: JobEvent) -> str:
    return f"id: {event.seq}\nevent: {event.event.value}\ndata: {event.model_dump_json()}\n\n"


def _is_terminal_stage(stage: ScanStage) -> bool:
    return stage in {ScanStage.COMPLETE, ScanStage.FAILED}


def _is_terminal_status(status: ScanJobStatus) -> bool:
    return status in {
        ScanJobStatus.COMPLETE,
        ScanJobStatus.FAILED,
        ScanJobStatus.EXPIRED,
    }


def _snapshot_event(job: ScanJob, seq: int, clock: Callable[[], datetime]) -> JobEvent:
    repo = job.repo
    if job.status is ScanJobStatus.FAILED:
        return JobEvent(
            event=ScanStage.FAILED,
            data={
                "code": job.error_code or "SCAN_FAILED",
                "message": job.error_message or "Scan failed.",
                "retryable": False,
            },
            seq=seq,
            ts=job.finished_at or clock(),
        )
    return JobEvent(
        event=ScanStage.COMPLETE,
        data={
            "result_url": f"/r/{repo.owner}/{repo.name}/{repo.short_sha}",
            "summary_url": f"/api/r/{repo.owner}/{repo.name}/{repo.short_sha}/summary.json",
            "artifact_kinds": [kind.value for kind in ArtifactKind],
        },
        seq=seq,
        ts=job.finished_at or clock(),
    )


async def _read_state(redis: Any, job_id: UUID) -> JobState | None:
    raw = await redis.get(state_key(job_id))
    if raw is None:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    return JobState.model_validate_json(raw)


async def _next_pubsub_message(pubsub: Any, timeout: float) -> Any:
    getter = pubsub.get_message(ignore_subscribe_messages=True, timeout=timeout)
    try:
        return await asyncio.wait_for(getter, timeout=timeout + 0.5)
    except TimeoutError:
        return None


async def _close_pubsub(pubsub: Any, channel: str) -> None:
    with contextlib.suppress(Exception):
        await pubsub.unsubscribe(channel)
    closer = getattr(pubsub, "aclose", None) or getattr(pubsub, "close", None)
    if closer is not None:
        result = closer()
        if inspect.isawaitable(result):
            with contextlib.suppress(Exception):
                await result


async def stream_job_events(
    redis: Any,
    job_id: UUID,
    *,
    last_event_id: int = 0,
    keepalive_seconds: float = 15.0,
    initial_job: ScanJob | None = None,
    clock: Callable[[], datetime] | None = None,
) -> AsyncIterator[str]:
    channel = channel_name(job_id)
    pubsub = redis.pubsub()
    seen_seq = max(0, last_event_id)
    terminal_seen = False
    now = clock or (lambda: datetime.now(UTC))

    try:
        await pubsub.subscribe(channel)
        state = await _read_state(redis, job_id)

        if state is not None:
            for event in sorted(state.events, key=lambda item: item.seq):
                if event.seq <= seen_seq:
                    continue
                seen_seq = event.seq
                yield format_sse_frame(event)
                if _is_terminal_stage(event.event):
                    terminal_seen = True
            if terminal_seen:
                return
            if state.status is ScanJobStatus.EXPIRED:
                return
            if _is_terminal_status(state.status) or (
                initial_job is not None and _is_terminal_status(initial_job.status)
            ):
                if initial_job is not None:
                    snapshot = _snapshot_event(initial_job, seen_seq + 1, now)
                    yield format_sse_frame(snapshot)
                return
        elif initial_job is not None and _is_terminal_status(initial_job.status):
            snapshot = _snapshot_event(initial_job, seen_seq + 1, now)
            yield format_sse_frame(snapshot)
            return

        while not terminal_seen:
            message = await _next_pubsub_message(pubsub, keepalive_seconds)
            if message is None:
                yield ": keepalive\n\n"
                continue
            if message.get("type") != "message":
                continue
            raw = message.get("data")
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            if not isinstance(raw, str):
                continue
            try:
                event = JobEvent.model_validate_json(raw)
            except ValueError:
                continue
            if event.seq <= seen_seq:
                continue
            seen_seq = event.seq
            yield format_sse_frame(event)
            if _is_terminal_stage(event.event):
                terminal_seen = True
    finally:
        await _close_pubsub(pubsub, channel)
