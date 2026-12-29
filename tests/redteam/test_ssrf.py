from __future__ import annotations

import httpx
import pytest

from app.github import GitHubPreflight

SSRF_CORPUS = [
    "http://169.254.169.254/latest/meta-data",
    "https://169.254.169.254/latest/meta-data",
    "https://github.com@evil.com/a/b",
    "https://user:pass@github.com/a/b",
    "file:///etc/passwd",
    "https://github.com/a/b/../../c",
    "https://127.0.0.1/a/b",
    "https://[::1]/a/b",
    "https://[::ffff:127.0.0.1]/a/b",
    "https://github.com:443/a/b",
    "https://github.com/a/b?redirect=http://127.0.0.1",
    "https://github.com/a/b#fragment",
    "https://github.com/a/%2e%2e/b",
    "https://github.com/a/b%2f..%2f..%2fetc",
    "https://github.com/a/b.git",
    "https://github.com./a/b",
    "https://github.com/a/b/",
    "https://github.com/a//b",
    "http://github.com/a/b",
    "ssh://git@github.com/a/b",
    "git@github.com:a/b.git",
    "https://evil.com/github.com/a/b",
    "https://github.com/a/b\\c",
    "https://github.com/a/b%00",
    "https://github.com/a/\u202eb",
]

ROUTE_CORPUS = [
    "/169.254.169.254/latest",
    "/127.0.0.1/repo",
    "/github.com@evil.com/repo",
    "/file:/etc",
    "/user:pass@github.com/repo",
    "/%2e%2e/%2e%2e",
    "/a/%2e%2e",
    "/a/b%3Fredirect=169.254.169.254",
    "/a/b%23fragment",
    "/a/b.git",
    "/a/b%5Cc",
    "/a/%00/b",
]


@pytest.mark.parametrize("attack", SSRF_CORPUS)
async def test_post_scan_rejects_ssrf_without_leaving_service(
    redteam_factory: object,
    attack: str,
) -> None:
    harness = await redteam_factory()  # type: ignore[operator]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        response = await client.post("/api/scans", json={"repo_url": attack})

    assert response.status_code in {400, 404, 413, 422}
    assert response.headers["cache-control"] == "no-store"
    assert harness.preflight.calls == []
    assert harness.intake.calls == []


@pytest.mark.parametrize("path", ROUTE_CORPUS)
async def test_url_swap_rejects_path_attacks_without_preflight(
    redteam_factory: object,
    path: str,
) -> None:
    harness = await redteam_factory()  # type: ignore[operator]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        response = await client.get(path, follow_redirects=False)

    assert response.status_code in {400, 404, 422}
    assert harness.preflight.calls == []
    assert harness.intake.calls == []


@pytest.mark.parametrize("endpoint", ["post", "get"])
async def test_github_redirect_is_rejected_before_following(
    redteam_factory: object,
    settings: object,
    endpoint: str,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest"})

    async def public_dns(_host: str, _port: int) -> list[str]:
        return ["140.82.114.6"]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as github_client:
        preflight = GitHubPreflight(
            settings,  # type: ignore[arg-type]
            github_client,
            _NullRedis(),
            resolver=public_dns,
        )
        harness = await redteam_factory(preflight=preflight)  # type: ignore[operator]
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=harness.app),
            base_url="http://localhost:8000",
        ) as client:
            if endpoint == "post":
                response = await client.post(
                    "/api/scans",
                    json={"repo_url": "https://github.com/octocat/Hello-World"},
                )
            else:
                response = await client.get("/octocat/Hello-World", follow_redirects=False)

    assert response.status_code == 502
    assert "GITHUB_REDIRECT_REJECTED" in response.text
    assert len(requests) == 1
    assert str(requests[0].url) == "https://api.github.com/repos/octocat/Hello-World"


@pytest.mark.parametrize("address", ["169.254.169.254", "127.0.0.1", "::ffff:127.0.0.1"])
async def test_private_dns_resolution_blocks_both_intake_routes(
    redteam_factory: object,
    settings: object,
    address: str,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={})

    async def private_dns(_host: str, _port: int) -> list[str]:
        return [address]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as github_client:
        preflight = GitHubPreflight(
            settings,  # type: ignore[arg-type]
            github_client,
            _NullRedis(),
            resolver=private_dns,
        )
        harness = await redteam_factory(preflight=preflight)  # type: ignore[operator]
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=harness.app),
            base_url="http://localhost:8000",
        ) as client:
            post_response = await client.post(
                "/api/scans",
                json={"repo_url": "https://github.com/octocat/Hello-World"},
            )
            get_response = await client.get("/octocat/Hello-World")

    assert post_response.status_code == 502
    assert get_response.status_code == 502
    assert post_response.json()["error"]["code"] == "GITHUB_SSRF_BLOCKED"
    assert requests == []


async def test_ssrf_corpus_has_no_duplicate_values() -> None:
    assert len(SSRF_CORPUS) == len(set(SSRF_CORPUS))


class _NullRedis:
    async def get(self, _key: str) -> None:
        return None

    async def set(self, _key: str, _value: str, ex: int | None = None) -> bool:
        return True

    async def delete(self, _key: str) -> int:
        return 0
