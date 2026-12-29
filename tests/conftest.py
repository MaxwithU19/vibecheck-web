from __future__ import annotations

import pytest

from app.config import Settings


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    for name in (
        "APP_ENV",
        "PORT",
        "DATABASE_URL",
        "REDIS_URL",
        "GITHUB_TOKEN",
        "PRIMARY_ORIGIN",
        "ARTIFACT_ORIGIN",
        "MCP_ALLOWED_ORIGINS",
        "VIBECHECK_OFFLINE_DEFAULT",
        "RATE_FRESH_SCANS_PER_HOUR",
        "MCP_RATE_LIMIT_PER_MINUTE",
        "ARTIFACT_TTL_HOURS",
        "MAX_REPO_KB",
        "MAX_WORKTREE_KB",
        "MAX_ARTIFACT_BYTES",
        "MAX_BUNDLE_BYTES",
        "MCP_MAX_BODY_BYTES",
        "MCP_WAIT_SECONDS",
        "META_CACHE_TTL_SECONDS",
        "SCAN_LOCK_TTL_SECONDS",
        "CLONE_TIMEOUT_SECONDS",
        "SCAN_DEADLINE_SECONDS",
        "SSE_KEEPALIVE_SECONDS",
        "TRUSTED_PROXY_HOPS",
        "IP_HASH_SECRET",
        "LOG_LEVEL",
        "VIBECHECK_BIN",
        "VIBECHECK_MIN_VERSION",
        "WORKER_CONCURRENCY",
    ):
        monkeypatch.delenv(name, raising=False)
    return Settings(_env_file=None)
