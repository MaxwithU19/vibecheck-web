from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class AppEnv(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class LogLevel(StrEnum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


_ORIGIN_PATTERN = re.compile(
    r"^(?P<scheme>https?)://(?P<host>[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)"
    r"(?::(?P<port>[0-9]{1,5}))?$"
)
_PLACEHOLDER_IP_SECRETS = frozenset(
    {
        "local-dev-ip-hash-secret",
        "change-me",
        "changeme",
        "replace-me",
    }
)
_DEFAULT_DATABASE_URL = "postgresql+asyncpg://vibecheck:vibecheck@localhost:5432/vibecheck"
_DEFAULT_REDIS_URL = "redis://localhost:6379/0"


def _parse_strict_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if value == "true":
        return True
    if value == "false":
        return False
    raise ValueError("boolean values must be the literal string true or false")


def _normalize_origin(value: str, field_name: str) -> str:
    if not value or not value.isascii():
        raise ValueError(f"{field_name} must be a non-empty ASCII origin")
    match = _ORIGIN_PATTERN.fullmatch(value)
    if match is None:
        raise ValueError(f"{field_name} must be an origin without path, query, or fragment")

    scheme = match.group("scheme").lower()
    host = match.group("host").lower()
    if host.startswith(".") or host.endswith(".") or ".." in host:
        raise ValueError(f"{field_name} has an invalid host")

    port_text = match.group("port")
    if port_text is None:
        port = None
    else:
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError(f"{field_name} has an invalid port")

    default_port = 443 if scheme == "https" else 80
    if port in {None, default_port}:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=None,
        extra="ignore",
        case_sensitive=False,
        frozen=True,
    )

    app_env: AppEnv = AppEnv.DEVELOPMENT
    port: int = Field(default=8000, ge=1, le=65535)
    database_url: str = _DEFAULT_DATABASE_URL
    redis_url: str = _DEFAULT_REDIS_URL
    github_token: str = ""
    primary_origin: str = "http://localhost:8000"
    artifact_origin: str = ""
    mcp_allowed_origins: Annotated[list[str], NoDecode] = ["http://localhost:8000"]
    vibecheck_offline_default: bool = True
    rate_fresh_scans_per_hour: int = Field(default=5, ge=1, le=10_000)
    mcp_rate_limit_per_minute: int = Field(default=60, ge=1, le=10_000)
    artifact_ttl_hours: int = Field(default=24, ge=1, le=720)
    max_repo_kb: int = Field(default=100_000, ge=1, le=100_000)
    max_worktree_kb: int = Field(default=262_144, ge=1, le=524_288)
    max_artifact_bytes: int = Field(default=8_388_608, ge=1024, le=8_388_608)
    max_bundle_bytes: int = Field(default=33_554_432, ge=16_384, le=33_554_432)
    mcp_max_body_bytes: int = Field(default=65_536, ge=1024, le=65_536)
    mcp_wait_seconds: int = Field(default=45, ge=1, le=60)
    meta_cache_ttl_seconds: int = Field(default=300, ge=1, le=300)
    scan_lock_ttl_seconds: int = Field(default=180, ge=60, le=300)
    clone_timeout_seconds: int = Field(default=20, ge=5, le=20)
    scan_deadline_seconds: int = Field(default=60, ge=30, le=60)
    sse_keepalive_seconds: int = Field(default=15, ge=5, le=30)
    trusted_proxy_hops: int = Field(default=1, ge=0, le=5)
    ip_hash_secret: str = "local-dev-ip-hash-secret"
    log_level: LogLevel = LogLevel.INFO
    vibecheck_bin: str = "vibecheck"
    vibecheck_min_version: str = "2.2.1"
    worker_concurrency: int = Field(default=2, ge=1, le=16)

    @field_validator("vibecheck_offline_default", mode="before")
    @classmethod
    def validate_strict_boolean(cls, value: object) -> bool:
        return _parse_strict_bool(value)

    @field_validator("database_url", mode="before")
    @classmethod
    def normalize_database_url(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        if value.startswith("postgresql://"):
            return "postgresql+asyncpg://" + value.removeprefix("postgresql://")
        if value.startswith("postgres://"):
            return "postgresql+asyncpg://" + value.removeprefix("postgres://")
        return value

    @field_validator("primary_origin", mode="before")
    @classmethod
    def validate_primary_origin(cls, value: object) -> object:
        return _normalize_origin(str(value), "PRIMARY_ORIGIN")

    @field_validator("artifact_origin", mode="before")
    @classmethod
    def validate_artifact_origin(cls, value: object) -> object:
        if value in {"", None}:
            return ""
        return _normalize_origin(str(value), "ARTIFACT_ORIGIN")

    @field_validator("mcp_allowed_origins", mode="before")
    @classmethod
    def validate_mcp_allowed_origins(cls, value: object) -> object:
        if isinstance(value, str):
            if not value.strip():
                return []
            values = [item.strip() for item in value.split(",")]
        elif isinstance(value, (list, tuple)):
            values = list(value)
        else:
            raise ValueError("MCP_ALLOWED_ORIGINS must be comma-separated origins")
        return [_normalize_origin(str(item), "MCP_ALLOWED_ORIGINS") for item in values]

    @field_validator("database_url")
    @classmethod
    def validate_database_scheme(cls, value: str) -> str:
        if not value.startswith("postgresql+asyncpg://"):
            raise ValueError("DATABASE_URL must use PostgreSQL")
        return value

    @field_validator("redis_url")
    @classmethod
    def validate_redis_scheme(cls, value: str) -> str:
        if not value.startswith(("redis://", "rediss://", "unix://")):
            raise ValueError("REDIS_URL must use redis, rediss, or unix scheme")
        return value

    @field_validator("vibecheck_min_version")
    @classmethod
    def validate_min_version(cls, value: str) -> str:
        if value != "2.2.1":
            raise ValueError("VIBECHECK_MIN_VERSION must remain 2.2.1 in v1")
        return value

    @model_validator(mode="after")
    def validate_production_requirements(self) -> Settings:
        if self.artifact_origin and self.artifact_origin == self.primary_origin:
            raise ValueError("ARTIFACT_ORIGIN must be distinct from PRIMARY_ORIGIN")

        if self.app_env is not AppEnv.PRODUCTION:
            return self

        missing = [
            name
            for name, field_name in (
                ("DATABASE_URL", "database_url"),
                ("REDIS_URL", "redis_url"),
                ("IP_HASH_SECRET", "ip_hash_secret"),
            )
            if field_name not in self.model_fields_set
        ]
        if missing:
            raise ValueError(f"production requires {', '.join(missing)}")

        if self.database_url == _DEFAULT_DATABASE_URL:
            raise ValueError("production DATABASE_URL must not use the development default")
        if self.redis_url == _DEFAULT_REDIS_URL:
            raise ValueError("production REDIS_URL must not use the development default")
        if len(self.ip_hash_secret) < 32 or self.ip_hash_secret in _PLACEHOLDER_IP_SECRETS:
            raise ValueError("production IP_HASH_SECRET must be at least 32 characters")

        origins = [self.primary_origin, *self.mcp_allowed_origins]
        if self.artifact_origin:
            origins.append(self.artifact_origin)
        if any(not origin.startswith("https://") for origin in origins):
            raise ValueError("production origins must use HTTPS")
        if self.log_level is LogLevel.DEBUG:
            raise ValueError("production does not allow DEBUG logging")
        return self

    @property
    def mcp_allowed_origin_set(self) -> set[str]:
        return set(self.mcp_allowed_origins)

    @property
    def secret_values(self) -> tuple[str, ...]:
        values: list[str] = [
            self.database_url,
            self.redis_url,
            self.github_token,
            self.ip_hash_secret,
        ]
        for url in (self.database_url, self.redis_url):
            try:
                password = urlsplit(url).password
            except ValueError:
                password = None
            if password and _is_distinctive_secret(password):
                values.append(password)
        seen: set[str] = set()
        return tuple(value for value in values if value and not (value in seen or seen.add(value)))


def _is_distinctive_secret(value: str) -> bool:
    """True when a password looks secret-worthy rather than a short word-like default."""
    return len(value) >= 12 or not value.isalnum()


def get_settings() -> Settings:
    return Settings()
