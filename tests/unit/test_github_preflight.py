from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app.config import Settings
from app.github import GitHubPreflight, GitHubPreflightError
from app.models import RepoRef

SHA = "a" * 40
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)


class FakeRedis:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.set_calls: list[tuple[str, str, int | None]] = []

    async def get(self, key: str) -> str | None:
        return self.values.get(key)

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        self.values[key] = value
        self.ttls[key] = ex or 0
        self.set_calls.append((key, value, ex))
        return True

    async def delete(self, key: str) -> int:
        existed = key in self.values
        self.values.pop(key, None)
        self.ttls.pop(key, None)
        return int(existed)


async def resolve_global(_host: str, _port: int) -> list[str]:
    return ["140.82.114.6"]


def repo_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "id": 42,
        "private": False,
        "visibility": "public",
        "disabled": False,
        "size": 1024,
        "default_branch": "main",
    }
    payload.update(overrides)
    return payload


def make_transport(
    metadata: dict[str, object] | None = None,
    branch: dict[str, object] | None = None,
    *,
    metadata_status: int = 200,
    branch_status: int = 200,
    calls: list[httpx.Request] | None = None,
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request)
        if request.url.path.endswith("/branches/main"):
            return httpx.Response(
                branch_status,
                json=branch if branch is not None else {"commit": {"sha": SHA}},
            )
        return httpx.Response(
            metadata_status,
            json=metadata if metadata is not None else repo_payload(),
        )

    return httpx.MockTransport(handler)


async def test_resolves_public_repo_without_redirects(settings: Settings) -> None:
    calls: list[httpx.Request] = []
    redis = FakeRedis()
    async with httpx.AsyncClient(transport=make_transport(calls=calls)) as client:
        preflight = GitHubPreflight(
            settings,
            client,
            redis,
            resolver=resolve_global,
            clock=lambda: NOW,
        )
        result = await preflight.resolve("octocat", "Hello-World")

    assert result == RepoRef(
        owner="octocat",
        name="Hello-World",
        repo_id=42,
        default_branch="main",
        sha=SHA,
    )
    assert [request.url.path for request in calls] == [
        "/repos/octocat/Hello-World",
        "/repos/octocat/Hello-World/branches/main",
    ]
    assert calls[0].headers["accept"] == "application/vnd.github+json"
    assert calls[0].headers["x-github-api-version"] == "2022-11-28"
    key = "repo:meta:octocat:Hello-World"
    assert redis.ttls[key] == 300
    assert json.loads(redis.values[key])["checked_at"] == "2026-12-29T12:00:00Z"


@pytest.mark.parametrize(
    ("payload", "code", "status"),
    [
        ({"private": True, "visibility": "private"}, "REPO_UNAVAILABLE", 400),
        ({"private": False, "visibility": "private"}, "REPO_UNAVAILABLE", 400),
        ({"disabled": True}, "REPO_UNAVAILABLE", 400),
        ({"size": 0}, "REPO_EMPTY", 400),
        ({"size": 100_001}, "REPO_TOO_LARGE", 413),
        ({"id": 0}, "REPO_UNAVAILABLE", 400),
        ({"default_branch": ""}, "REPO_UNAVAILABLE", 400),
    ],
)
async def test_rejects_ineligible_repo(
    settings: Settings,
    payload: dict[str, object],
    code: str,
    status: int,
) -> None:
    calls: list[httpx.Request] = []
    redis = FakeRedis()
    async with httpx.AsyncClient(
        transport=make_transport(repo_payload(**payload), calls=calls)
    ) as client:
        preflight = GitHubPreflight(
            settings, client, redis, resolver=resolve_global, clock=lambda: NOW
        )
        with pytest.raises(GitHubPreflightError) as error:
            await preflight.resolve("owner", "repo")

    assert error.value.code == code
    assert error.value.status_code == status
    assert len(calls) == 1
    assert redis.values == {}


@pytest.mark.parametrize("sha", ["A" * 40, "a" * 39, "g" * 40, "", None])
async def test_rejects_invalid_branch_sha(settings: Settings, sha: object) -> None:
    redis = FakeRedis()
    async with httpx.AsyncClient(
        transport=make_transport(branch={"commit": {"sha": sha}})
    ) as client:
        preflight = GitHubPreflight(
            settings, client, redis, resolver=resolve_global, clock=lambda: NOW
        )
        with pytest.raises(GitHubPreflightError) as error:
            await preflight.resolve("owner", "repo")

    assert error.value.code == "REPO_UNAVAILABLE"
    assert redis.values == {}


async def test_cache_is_reused_only_within_ttl(settings: Settings) -> None:
    calls: list[httpx.Request] = []
    redis = FakeRedis()
    async with httpx.AsyncClient(transport=make_transport(calls=calls)) as client:
        preflight = GitHubPreflight(
            settings, client, redis, resolver=resolve_global, clock=lambda: NOW
        )
        first = await preflight.resolve("owner", "repo")
        second = await preflight.resolve("owner", "repo")
        assert first == second
        assert len(calls) == 2

        clock_time = NOW
        preflight._clock = lambda: clock_time
        cached = await preflight.resolve("owner", "repo")
        assert cached == first
        assert len(calls) == 2

        clock_time = NOW + timedelta(seconds=301)
        third = await preflight.resolve("owner", "repo")
        assert third == first
        assert len(calls) == 4


async def test_failed_preflight_never_writes_cache(settings: Settings) -> None:
    redis = FakeRedis()
    async with httpx.AsyncClient(
        transport=make_transport(metadata_status=404, branch_status=404)
    ) as client:
        preflight = GitHubPreflight(
            settings, client, redis, resolver=resolve_global, clock=lambda: NOW
        )
        with pytest.raises(GitHubPreflightError) as error:
            await preflight.resolve("owner", "repo")

    assert error.value.code == "REPO_UNAVAILABLE"
    assert redis.values == {}


async def test_malformed_cache_is_ignored_and_replaced(settings: Settings) -> None:
    calls: list[httpx.Request] = []
    redis = FakeRedis()
    redis.values["repo:meta:owner:repo"] = "{not json"
    async with httpx.AsyncClient(transport=make_transport(calls=calls)) as client:
        preflight = GitHubPreflight(
            settings, client, redis, resolver=resolve_global, clock=lambda: NOW
        )
        result = await preflight.resolve("owner", "repo")

    assert result.sha == SHA
    assert len(calls) == 2
    assert json.loads(redis.values["repo:meta:owner:repo"])["repo"]["sha"] == SHA


async def test_token_is_only_sent_to_fixed_api_origin(settings: Settings) -> None:
    calls: list[httpx.Request] = []
    canary = "ghp_unique_token_canary"
    configured = settings.model_copy(update={"github_token": canary})
    async with httpx.AsyncClient(transport=make_transport(calls=calls)) as client:
        preflight = GitHubPreflight(
            configured, client, FakeRedis(), resolver=resolve_global, clock=lambda: NOW
        )
        await preflight.resolve("owner", "repo")

    assert all(request.url.host == "api.github.com" for request in calls)
    assert all(request.headers["authorization"] == f"Bearer {canary}" for request in calls)
