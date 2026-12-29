from __future__ import annotations

import fakeredis.aioredis

from app.security.coalesce import ScanCoalescer, lock_key

OWNER = "octocat"
REPO = "Hello-World"
SHA = "a" * 40
JOB_A = "00000000-0000-4000-8000-000000000001"
JOB_B = "00000000-0000-4000-8000-000000000002"


async def test_lock_key_is_exact_and_acquire_is_nx() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    coalescer = ScanCoalescer(redis)

    assert lock_key(OWNER, REPO, SHA) == f"lock:scan:{OWNER}:{REPO}:{SHA}"
    assert await coalescer.acquire(OWNER, REPO, SHA, JOB_A, 180) is True
    assert await coalescer.acquire(OWNER, REPO, SHA, JOB_B, 180) is False
    assert await coalescer.get(OWNER, REPO, SHA) == JOB_A
    assert 0 < await redis.ttl(lock_key(OWNER, REPO, SHA)) <= 180
    await redis.aclose()


async def test_renew_only_succeeds_for_matching_owner() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    coalescer = ScanCoalescer(redis)
    key = lock_key(OWNER, REPO, SHA)
    await coalescer.acquire(OWNER, REPO, SHA, JOB_A, 180)
    await redis.expire(key, 5)

    assert await coalescer.renew(OWNER, REPO, SHA, JOB_B, 180) is False
    assert await redis.ttl(key) <= 5
    assert await coalescer.renew(OWNER, REPO, SHA, JOB_A, 180) is True
    assert await redis.ttl(key) > 170
    await redis.aclose()


async def test_release_compare_and_delete() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    coalescer = ScanCoalescer(redis)
    await coalescer.acquire(OWNER, REPO, SHA, JOB_A, 180)

    assert await coalescer.release(OWNER, REPO, SHA, JOB_B) is False
    assert await coalescer.get(OWNER, REPO, SHA) == JOB_A
    assert await coalescer.release(OWNER, REPO, SHA, JOB_A) is True
    assert await coalescer.get(OWNER, REPO, SHA) is None
    assert await coalescer.release(OWNER, REPO, SHA, JOB_A) is False
    await redis.aclose()
