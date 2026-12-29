from __future__ import annotations

from typing import Any

_RENEW_SCRIPT = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
end
return 0
"""

_RELEASE_SCRIPT = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
"""


def lock_key(owner: str, repo: str, sha: str) -> str:
    return f"lock:scan:{owner}:{repo}:{sha}"


class ScanCoalescer:
    def __init__(self, redis: Any) -> None:
        self.redis = redis

    async def acquire(
        self,
        owner: str,
        repo: str,
        sha: str,
        job_id: object,
        ttl_seconds: int,
    ) -> bool:
        if ttl_seconds < 1:
            raise ValueError("ttl_seconds must be positive")
        return bool(
            await self.redis.set(
                lock_key(owner, repo, sha),
                str(job_id),
                nx=True,
                ex=ttl_seconds,
            )
        )

    async def renew(
        self,
        owner: str,
        repo: str,
        sha: str,
        job_id: object,
        ttl_seconds: int,
    ) -> bool:
        if ttl_seconds < 1:
            raise ValueError("ttl_seconds must be positive")
        result = await self.redis.eval(
            _RENEW_SCRIPT,
            1,
            lock_key(owner, repo, sha),
            str(job_id),
            str(ttl_seconds),
        )
        return bool(int(result))

    async def get(self, owner: str, repo: str, sha: str) -> str | None:
        value = await self.redis.get(lock_key(owner, repo, sha))
        if value is None:
            return None
        return value.decode("utf-8") if isinstance(value, bytes) else str(value)

    async def release(
        self,
        owner: str,
        repo: str,
        sha: str,
        job_id: object,
    ) -> bool:
        result = await self.redis.eval(
            _RELEASE_SCRIPT,
            1,
            lock_key(owner, repo, sha),
            str(job_id),
        )
        return bool(int(result))
