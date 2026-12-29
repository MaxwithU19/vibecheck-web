from __future__ import annotations

from taskiq_redis import RedisStreamBroker

from app.queue.taskiq import SCAN_TASK_NAME, WORKER_GROUP, WORKER_STREAM


def test_worker_entrypoint_registers_the_scan_task() -> None:
    from app.worker import main

    assert isinstance(main.broker, RedisStreamBroker)
    assert main.broker.queue_name == WORKER_STREAM
    assert main.broker.consumer_group_name == WORKER_GROUP
    assert main.broker.find_task(SCAN_TASK_NAME) is not None
