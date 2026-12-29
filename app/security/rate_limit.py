from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

_COMPONENT_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

_SLIDING_WINDOW_SCRIPT = """
local time = redis.call('TIME')
local now_ms = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
local window_ms = tonumber(ARGV[1]) * 1000
local limit = tonumber(ARGV[2])
local key = KEYS[1]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count < limit then
    redis.call('ZADD', key, now_ms, ARGV[3])
    redis.call('PEXPIRE', key, window_ms)
    return {1, limit - count - 1, 0}
end

local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local retry_after = 1
if oldest[2] then
    local retry_ms = tonumber(oldest[2]) + window_ms - now_ms
    retry_after = math.max(1, math.ceil(retry_ms / 1000))
end
return {0, 0, retry_after}
"""


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    allowed: bool
    remaining: int
    retry_after: int


def _validate_component(value: str, label: str) -> str:
    if not isinstance(value, str) or _COMPONENT_PATTERN.fullmatch(value) is None:
        raise ValueError(f"unsafe {label} for rate-limit key")
    return value


class SlidingWindowLimiter:
    def __init__(self, redis: Any) -> None:
        self.redis = redis

    async def allow(
        self,
        scope: str,
        ip_hash: str,
        limit: int,
        window_seconds: int | float,
    ) -> RateLimitDecision:
        scope = _validate_component(scope, "scope")
        ip_hash = _validate_component(ip_hash, "ip hash")
        if limit < 1 or window_seconds <= 0:
            raise ValueError("limit and window must be positive")

        key = f"rate:{scope}:{ip_hash}"
        result = await self.redis.eval(
            _SLIDING_WINDOW_SCRIPT,
            1,
            key,
            str(window_seconds),
            str(limit),
            str(uuid4()),
        )
        return RateLimitDecision(
            allowed=bool(int(result[0])),
            remaining=int(result[1]),
            retry_after=int(result[2]),
        )

    async def count(self, scope: str, ip_hash: str) -> int:
        scope = _validate_component(scope, "scope")
        ip_hash = _validate_component(ip_hash, "ip hash")
        return int(await self.redis.zcard(f"rate:{scope}:{ip_hash}"))
