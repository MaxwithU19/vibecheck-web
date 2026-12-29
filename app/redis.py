from __future__ import annotations

from dataclasses import dataclass

from redis.asyncio import Redis

from app.config import Settings


@dataclass(slots=True)
class RedisConnections:
    client: Redis
    pubsub_client: Redis

    @classmethod
    def from_settings(cls, settings: Settings) -> RedisConnections:
        return cls(
            client=Redis.from_url(settings.redis_url, decode_responses=False),
            pubsub_client=Redis.from_url(settings.redis_url, decode_responses=False),
        )

    async def aclose(self) -> None:
        await self.client.aclose()
        await self.pubsub_client.aclose()
