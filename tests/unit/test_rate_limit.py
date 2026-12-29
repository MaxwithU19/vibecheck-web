from __future__ import annotations

import asyncio

import fakeredis.aioredis
import pytest

from app.security.rate_limit import RateLimitDecision, SlidingWindowLimiter

IP_HASH = "a" * 64


async def test_concurrent_requests_allow_exactly_limit() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    limiter = SlidingWindowLimiter(redis)

    decisions = await asyncio.gather(
        *(limiter.allow("scan", IP_HASH, limit=5, window_seconds=3600) for _ in range(50))
    )

    assert sum(decision.allowed for decision in decisions) == 5
    assert all(isinstance(decision, RateLimitDecision) for decision in decisions)
    assert await limiter.count("scan", IP_HASH) == 5
    assert await redis.zcard(f"rate:scan:{IP_HASH}") == 5
    assert 0 < await redis.ttl(f"rate:scan:{IP_HASH}") <= 3600
    await redis.aclose()


async def test_denial_returns_ceiling_retry_seconds() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    limiter = SlidingWindowLimiter(redis)
    await limiter.allow("mcp", IP_HASH, limit=1, window_seconds=60)

    denied = await limiter.allow("mcp", IP_HASH, limit=1, window_seconds=60)

    assert denied.allowed is False
    assert denied.remaining == 0
    assert denied.retry_after == 60
    await redis.aclose()


async def test_window_expires_old_entries() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    limiter = SlidingWindowLimiter(redis)
    first = await limiter.allow("scan", IP_HASH, limit=1, window_seconds=1)
    assert first.allowed is True

    await asyncio.sleep(1.05)
    second = await limiter.allow("scan", IP_HASH, limit=1, window_seconds=1)

    assert second.allowed is True
    assert await limiter.count("scan", IP_HASH) == 1
    await redis.aclose()


@pytest.mark.parametrize("scope", ["", "bad:scope", "bad scope", "scan\n"])
async def test_rejects_unsafe_key_components(scope: str) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    limiter = SlidingWindowLimiter(redis)
    with pytest.raises(ValueError):
        await limiter.allow(scope, IP_HASH, limit=1, window_seconds=60)
    await redis.aclose()
