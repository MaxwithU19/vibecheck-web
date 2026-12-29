from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.config import AppEnv, LogLevel, get_settings


def _production_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@db.example.com/app")
    monkeypatch.setenv("REDIS_URL", "rediss://redis.example.com:6379/0")
    monkeypatch.setenv("PRIMARY_ORIGIN", "https://vibecheck.example.com")
    monkeypatch.setenv("MCP_ALLOWED_ORIGINS", "https://vibecheck.example.com")
    monkeypatch.setenv("IP_HASH_SECRET", "s" * 48)


def test_defaults_are_frozen(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "RATE_FRESH_SCANS_PER_HOUR",
        "ARTIFACT_TTL_HOURS",
        "VIBECHECK_OFFLINE_DEFAULT",
    ):
        monkeypatch.delenv(name, raising=False)

    loaded = get_settings()

    assert loaded.rate_fresh_scans_per_hour == 5
    assert loaded.artifact_ttl_hours == 24
    assert loaded.vibecheck_offline_default is True
    assert loaded.max_repo_kb == 100_000
    assert loaded.meta_cache_ttl_seconds == 300


def test_boolean_config_accepts_only_exact_true_false(monkeypatch: pytest.MonkeyPatch) -> None:
    for value in ("true", "false"):
        monkeypatch.setenv("VIBECHECK_OFFLINE_DEFAULT", value)
        assert get_settings().vibecheck_offline_default is (value == "true")

    for value in ("1", "yes", "TRUE", "off"):
        monkeypatch.setenv("VIBECHECK_OFFLINE_DEFAULT", value)
        with pytest.raises(ValidationError):
            get_settings()


def test_invalid_enum_and_integer_bounds_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_LEVEL", "verbose")
    with pytest.raises(ValidationError):
        get_settings()

    monkeypatch.setenv("LOG_LEVEL", "INFO")
    monkeypatch.setenv("RATE_FRESH_SCANS_PER_HOUR", "0")
    with pytest.raises(ValidationError):
        get_settings()


def test_database_url_normalizes_to_asyncpg(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@localhost:5432/app")
    assert get_settings().database_url == ("postgresql+asyncpg://user:pass@localhost:5432/app")


@pytest.mark.parametrize(
    "origin",
    [
        "https://example.com/",
        "https://example.com/path",
        "https://user:pass@example.com",
        "https://example.com?x=1",
        "https://example.com#frag",
        "https://*.example.com",
        "ftp://example.com",
    ],
)
def test_origins_are_strict(monkeypatch: pytest.MonkeyPatch, origin: str) -> None:
    monkeypatch.setenv("PRIMARY_ORIGIN", origin)
    with pytest.raises(ValidationError):
        get_settings()


def test_mcp_origins_are_csv_normalized(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "MCP_ALLOWED_ORIGINS",
        "https://Example.com:443, https://second.example.com",
    )
    loaded = get_settings()
    assert loaded.mcp_allowed_origins == [
        "https://example.com",
        "https://second.example.com",
    ]
    assert loaded.mcp_allowed_origin_set == {
        "https://example.com",
        "https://second.example.com",
    }


def test_production_requires_values_and_https(monkeypatch: pytest.MonkeyPatch) -> None:
    _production_env(monkeypatch)
    loaded = get_settings()
    assert loaded.app_env is AppEnv.PRODUCTION
    assert loaded.log_level is LogLevel.INFO
    assert loaded.database_url.startswith("postgresql+asyncpg://")

    monkeypatch.delenv("DATABASE_URL")
    with pytest.raises(ValidationError, match="DATABASE_URL"):
        get_settings()

    _production_env(monkeypatch)
    monkeypatch.setenv("PRIMARY_ORIGIN", "http://vibecheck.example.com")
    with pytest.raises(ValidationError, match="HTTPS"):
        get_settings()


def test_production_rejects_placeholder_ip_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    _production_env(monkeypatch)
    monkeypatch.setenv("IP_HASH_SECRET", "local-dev-ip-hash-secret")
    with pytest.raises(ValidationError):
        get_settings()


def test_production_rejects_debug_logging(monkeypatch: pytest.MonkeyPatch) -> None:
    _production_env(monkeypatch)
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    with pytest.raises(ValidationError, match="DEBUG"):
        get_settings()


def test_artifact_origin_must_differ_from_primary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIMARY_ORIGIN", "https://example.com")
    monkeypatch.setenv("ARTIFACT_ORIGIN", "https://example.com")
    with pytest.raises(ValidationError, match="distinct"):
        get_settings()


def test_secret_values_include_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:db-secret@localhost/app")
    monkeypatch.setenv("REDIS_URL", "redis://:redis-secret@localhost/0")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_token_canary")
    monkeypatch.setenv("IP_HASH_SECRET", "i" * 40)
    loaded = get_settings()
    assert "ghp_token_canary" in loaded.secret_values
    assert "redis://:redis-secret@localhost/0" in loaded.secret_values
    assert "db-secret" in loaded.secret_values
    assert "i" * 40 in loaded.secret_values


def test_secret_values_ignore_word_like_default_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+asyncpg://vibecheck:vibecheck@localhost:5432/vibecheck",
    )
    loaded = get_settings()
    assert "vibecheck" not in loaded.secret_values


def test_short_custom_password_is_still_a_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://user:abc123@db.internal:5432/app")
    loaded = get_settings()
    assert "abc123" in loaded.secret_values


def test_settings_are_frozen(monkeypatch: pytest.MonkeyPatch) -> None:
    loaded = get_settings()
    with pytest.raises(ValidationError):
        loaded.port = 9000
