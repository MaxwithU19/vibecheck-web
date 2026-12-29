from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from app.models import ExecutionRequest, ExecutionResult, ScanStage

ProgressCallback = Callable[[ScanStage, dict[str, Any]], Awaitable[None]]


class ScanExecutionError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ScanExecutor(Protocol):
    async def execute_scan(
        self,
        req: ExecutionRequest,
        progress_cb: ProgressCallback,
    ) -> ExecutionResult: ...
