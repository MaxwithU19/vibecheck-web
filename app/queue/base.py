from __future__ import annotations

from typing import Protocol

from app.models import ScanQueueMessage


class ScanQueue(Protocol):
    async def enqueue(self, message: ScanQueueMessage) -> None: ...
