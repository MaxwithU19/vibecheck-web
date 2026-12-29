from __future__ import annotations

from uuid import uuid4

from taskiq.message import TaskiqMessage
from taskiq_redis import RedisStreamBroker

from app.config import Settings
from app.models import ScanQueueMessage

SCAN_TASK_NAME = "vibecheck.scan.execute"
WORKER_STREAM = "taskiq:stream:vibecheck:scan"
DEAD_LETTER_STREAM = "taskiq:stream:vibecheck:dead"
WORKER_GROUP = "taskiq:group:vibecheck-worker"
STREAM_MAXLEN = 10_000
DEAD_LETTER_MAXLEN = 1_000


def build_scan_broker(settings: Settings) -> RedisStreamBroker:
    return RedisStreamBroker(
        url=settings.redis_url,
        queue_name=WORKER_STREAM,
        consumer_group_name=WORKER_GROUP,
        maxlen=STREAM_MAXLEN,
        approximate=True,
    )


class TaskiqScanQueue:
    def __init__(self, broker: RedisStreamBroker) -> None:
        self.broker = broker

    @classmethod
    def from_settings(cls, settings: Settings) -> TaskiqScanQueue:
        return cls(build_scan_broker(settings))

    async def enqueue(self, message: ScanQueueMessage) -> None:
        task_message = TaskiqMessage(
            task_id=uuid4().hex,
            task_name=SCAN_TASK_NAME,
            labels={},
            labels_types={},
            args=[message.model_dump(mode="json")],
            kwargs={},
        )
        broker_message = self.broker.formatter.dumps(task_message)
        await self.broker.kick(broker_message)
