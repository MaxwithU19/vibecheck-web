from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import socket
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from app.config import Settings
from app.errors import AppError
from app.models import RepoRef
from app.urls import parse_route_repo

logger = logging.getLogger("vibecheck.github")

API_ORIGIN = "https://api.github.com"
API_HOST = "api.github.com"
API_PORT = 443
_MAX_RESPONSE_BYTES = 1_048_576

AddressResolver = Callable[[str, int], Awaitable[Sequence[str | ipaddress._BaseAddress]]]

_ERROR_DEFAULTS: dict[str, tuple[int, str]] = {
    "REPO_UNAVAILABLE": (400, "Repository is unavailable."),
    "REPO_EMPTY": (400, "Repository is empty."),
    "REPO_TOO_LARGE": (413, "Repository exceeds the configured size limit."),
    "GITHUB_REDIRECT_REJECTED": (502, "GitHub responded with an unsafe redirect."),
    "GITHUB_SSRF_BLOCKED": (502, "GitHub API resolved to a non-public address."),
    "GITHUB_UNAVAILABLE": (502, "GitHub is temporarily unavailable."),
}


class GitHubPreflightError(AppError):
    def __init__(
        self, code: str, message: str | None = None, status_code: int | None = None
    ) -> None:
        default_status, default_message = _ERROR_DEFAULTS[code]
        super().__init__(
            code,
            message if message is not None else default_message,
            status_code if status_code is not None else default_status,
        )


async def _default_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    records = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(record[4][0]) for record in records]


def _format_utc(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _parse_utc(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _is_public_address(raw_address: str | ipaddress._BaseAddress) -> bool:
    try:
        address = (
            raw_address
            if isinstance(raw_address, (ipaddress.IPv4Address, ipaddress.IPv6Address))
            else ipaddress.ip_address(raw_address)
        )
    except ValueError:
        return False

    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        elif address.sixtofour is not None:
            address = address.sixtofour

    return (
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


class GitHubPreflight:
    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient,
        redis: Any,
        *,
        resolver: AddressResolver | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.settings = settings
        self.http_client = http_client
        self.redis = redis
        self._resolver = resolver or _default_resolver
        self._clock = clock or (lambda: datetime.now(UTC))
        self._cache_ttl = min(settings.meta_cache_ttl_seconds, 300)

    async def resolve(self, owner: str, name: str) -> RepoRef:
        parsed = parse_route_repo(owner, name)
        cache_key = f"repo:meta:{parsed.owner}:{parsed.name}"

        cached = await self._read_cache(cache_key, parsed.owner, parsed.name)
        if cached is not None:
            return cached

        metadata = await self._request_json(
            f"/repos/{quote(parsed.owner, safe='')}/{quote(parsed.name, safe='')}"
        )
        repo = self._validate_metadata(parsed.owner, parsed.name, metadata)
        branch_path = (
            f"/repos/{quote(parsed.owner, safe='')}/{quote(parsed.name, safe='')}"
            f"/branches/{quote(repo.default_branch, safe='')}"
        )
        branch = await self._request_json(branch_path)
        sha = self._extract_branch_sha(branch)
        if sha != repo.sha:
            repo = repo.model_copy(update={"sha": sha})

        await self._write_cache(cache_key, repo)
        return repo

    async def _ensure_public_resolution(self) -> None:
        try:
            addresses = await self._resolver(API_HOST, API_PORT)
        except Exception as error:
            raise GitHubPreflightError("GITHUB_UNAVAILABLE") from error
        if not addresses or any(not _is_public_address(address) for address in addresses):
            raise GitHubPreflightError("GITHUB_SSRF_BLOCKED")

    async def _request_json(self, path: str) -> dict[str, Any]:
        await self._ensure_public_resolution()
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.settings.github_token:
            headers["Authorization"] = f"Bearer {self.settings.github_token}"
        try:
            response = await self.http_client.get(
                f"{API_ORIGIN}{path}",
                headers=headers,
                timeout=5.0,
                follow_redirects=False,
            )
        except (httpx.TimeoutException, httpx.RequestError) as error:
            raise GitHubPreflightError("GITHUB_UNAVAILABLE") from error

        if 300 <= response.status_code < 400:
            raise GitHubPreflightError("GITHUB_REDIRECT_REJECTED")
        if len(response.content) > _MAX_RESPONSE_BYTES:
            raise GitHubPreflightError("GITHUB_UNAVAILABLE")
        if response.status_code in {404, 410, 451}:
            raise GitHubPreflightError("REPO_UNAVAILABLE")
        if response.status_code != 200:
            raise GitHubPreflightError("GITHUB_UNAVAILABLE")
        try:
            payload = response.json()
        except ValueError as error:
            raise GitHubPreflightError("GITHUB_UNAVAILABLE") from error
        if not isinstance(payload, dict):
            raise GitHubPreflightError("GITHUB_UNAVAILABLE")
        return payload

    def _validate_metadata(self, owner: str, name: str, payload: dict[str, Any]) -> RepoRef:
        private = payload.get("private")
        visibility = payload.get("visibility")
        disabled = payload.get("disabled")
        repo_id = payload.get("id")
        size = payload.get("size")
        default_branch = payload.get("default_branch")

        if (
            private is not False
            or (visibility is not None and visibility != "public")
            or disabled is True
            or isinstance(repo_id, bool)
            or not isinstance(repo_id, int)
            or repo_id <= 0
            or not isinstance(default_branch, str)
            or not default_branch
            or isinstance(size, bool)
            or not isinstance(size, int)
            or size < 0
        ):
            raise GitHubPreflightError("REPO_UNAVAILABLE")
        if size == 0:
            raise GitHubPreflightError("REPO_EMPTY")
        if size > self.settings.max_repo_kb:
            raise GitHubPreflightError(
                "REPO_TOO_LARGE",
                f"Repository exceeds the {self.settings.max_repo_kb} KB limit.",
            )
        try:
            return RepoRef(
                owner=owner,
                name=name,
                repo_id=repo_id,
                default_branch=default_branch,
                sha="0" * 40,
            )
        except ValueError as error:
            raise GitHubPreflightError("REPO_UNAVAILABLE") from error

    @staticmethod
    def _extract_branch_sha(payload: dict[str, Any]) -> str:
        commit = payload.get("commit")
        sha = commit.get("sha") if isinstance(commit, dict) else None
        if (
            not isinstance(sha, str)
            or len(sha) != 40
            or any(char not in "0123456789abcdef" for char in sha)
        ):
            raise GitHubPreflightError("REPO_UNAVAILABLE")
        return sha

    async def _read_cache(self, key: str, owner: str, name: str) -> RepoRef | None:
        try:
            raw = await self.redis.get(key)
        except Exception as error:
            logger.warning(
                "metadata cache read failed",
                extra={"error_type": type(error).__name__},
            )
            return None
        if not raw:
            return None
        try:
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            decoded = json.loads(raw)
            checked_at = _parse_utc(decoded["checked_at"])
            if checked_at is None:
                raise ValueError("missing cache timestamp")
            age = (self._clock() - checked_at).total_seconds()
            if age < 0 or age > self._cache_ttl:
                raise ValueError("expired cache timestamp")
            repo = RepoRef.model_validate(decoded["repo"])
            if repo.owner != owner or repo.name != name:
                raise ValueError("cache key mismatch")
            return repo
        except (KeyError, TypeError, ValueError):
            await self._delete_cache(key)
            return None

    async def _write_cache(self, key: str, repo: RepoRef) -> None:
        value = json.dumps(
            {
                "repo": repo.model_dump(mode="json"),
                "checked_at": _format_utc(self._clock()),
            },
            separators=(",", ":"),
        )
        try:
            await self.redis.set(key, value, ex=self._cache_ttl)
        except Exception as error:
            logger.warning(
                "metadata cache write failed",
                extra={"error_type": type(error).__name__},
            )

    async def _delete_cache(self, key: str) -> None:
        try:
            await self.redis.delete(key)
        except Exception as error:
            logger.warning(
                "metadata cache delete failed",
                extra={"error_type": type(error).__name__},
            )
