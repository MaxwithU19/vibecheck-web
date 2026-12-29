from __future__ import annotations

import httpx
import pytest

from app.config import Settings
from app.github import GitHubPreflight, GitHubPreflightError

SHA = "a" * 40


class RecordingRedis:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    async def get(self, key: str) -> str | None:
        return self.values.get(key)

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        self.values[key] = value
        return True

    async def delete(self, key: str) -> int:
        return int(self.values.pop(key, None) is not None)


async def global_dns(_host: str, _port: int) -> list[str]:
    return ["140.82.114.6"]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_rejects_redirects_before_branch_request(settings: Settings, status: int) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(status, headers={"Location": "http://127.0.0.1/"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        preflight = GitHubPreflight(settings, client, RecordingRedis(), resolver=global_dns)
        with pytest.raises(GitHubPreflightError) as error:
            await preflight.resolve("owner", "repo")

    assert error.value.code == "GITHUB_REDIRECT_REJECTED"
    assert len(calls) == 1


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.5",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
    ],
)
async def test_rejects_private_dns_before_http_request(settings: Settings, address: str) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={})

    async def private_dns(_host: str, _port: int) -> list[str]:
        return [address]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        preflight = GitHubPreflight(settings, client, RecordingRedis(), resolver=private_dns)
        with pytest.raises(GitHubPreflightError) as error:
            await preflight.resolve("owner", "repo")

    assert error.value.code == "GITHUB_SSRF_BLOCKED"
    assert error.value.status_code == 502
    assert calls == []


async def test_fails_closed_when_any_resolved_address_is_private(
    settings: Settings,
) -> None:
    calls: list[httpx.Request] = []

    async def mixed_dns(_host: str, _port: int) -> list[str]:
        return ["140.82.114.6", "127.0.0.1"]

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={}))
    ) as client:
        preflight = GitHubPreflight(settings, client, RecordingRedis(), resolver=mixed_dns)
        with pytest.raises(GitHubPreflightError) as error:
            await preflight.resolve("owner", "repo")

    assert error.value.code == "GITHUB_SSRF_BLOCKED"
    assert calls == []


async def test_redirect_on_branch_request_is_rejected(settings: Settings) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.path.endswith("/branches/main"):
            return httpx.Response(302, headers={"Location": "https://evil.test/"})
        return httpx.Response(
            200,
            json={
                "id": 1,
                "private": False,
                "visibility": "public",
                "size": 1,
                "default_branch": "main",
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        preflight = GitHubPreflight(settings, client, RecordingRedis(), resolver=global_dns)
        with pytest.raises(GitHubPreflightError) as error:
            await preflight.resolve("owner", "repo")

    assert error.value.code == "GITHUB_REDIRECT_REJECTED"
    assert len(calls) == 2


async def test_error_never_contains_token_canary(settings: Settings) -> None:
    canary = "ghp_error_token_canary"
    configured = settings.model_copy(update={"github_token": canary})

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=f"upstream exploded with {canary}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        preflight = GitHubPreflight(configured, client, RecordingRedis(), resolver=global_dns)
        with pytest.raises(GitHubPreflightError) as error:
            await preflight.resolve("owner", "repo")

    assert canary not in error.value.message
    assert error.value.code == "GITHUB_UNAVAILABLE"
