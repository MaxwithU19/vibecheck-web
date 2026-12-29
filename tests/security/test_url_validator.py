from __future__ import annotations

import pytest

from app.urls import (
    RESERVED_OWNERS,
    InvalidRepoUrl,
    canonical_github_url,
    parse_github_url,
    parse_route_repo,
)


@pytest.mark.parametrize(
    "value",
    [
        "https://github.com/octocat/Hello-World",
        "https://github.com/a/under_score",
        "https://github.com/Owner-1/repo.name",
        "https://github.com/a/" + "r" * 100,
    ],
)
def test_accepts_canonical(value: str) -> None:
    parsed = parse_github_url(value)
    assert canonical_github_url(parsed.owner, parsed.name) == value
    assert parse_route_repo(parsed.owner, parsed.name) == parsed


@pytest.mark.parametrize(
    "value",
    [
        "http://github.com/a/b",
        "https://user:pass@github.com/a/b",
        "https://github.com:443/a/b",
        "https://github.com/a/b?x=1",
        "https://github.com/a/b#x",
        "https://github.com/a/../b",
        "https://github.com/a/%2e%2e",
        "https://github.com/a/%2fb",
        "https://127.0.0.1/a/b",
        "https://[::1]/a/b",
        "https://github.com.evil.test/a/b",
        "https://api.github.com/a/b",
        "https://GITHUB.COM/a/b",
        "file:///etc/passwd",
        "git://github.com/a/b",
        "https://github.com/a/b/",
        "https://github.com/a/b/c",
        "https://github.com/a",
        "https://github.com//b",
        "https://github.com/a//b",
        "https://github.com/a/b.git",
        "https://github.com/a/.git",
        "https://github.com/a/.",
        "https://github.com/a/..",
        "https://github.com/a/b\\c",
        " https://github.com/a/b",
        "https://github.com/a/b ",
        "https://github.com/a/b\n",
        "https://github.com/a/b\x00",
        "https://github.com/a/\u202eb",
        "https://github.com/-bad/repo",
        "https://github.com/bad-/repo",
        "https://github.com/bad_owner/repo",
        "https://github.com/a/" + "r" * 101,
        "https://github.com/a/",
        "https://github.com/",
        "",
        "not-a-url",
    ],
)
def test_rejects_noncanonical(value: str) -> None:
    with pytest.raises(InvalidRepoUrl) as error:
        parse_github_url(value)
    assert error.value.code == "INVALID_REPO_URL"
    assert error.value.status_code == 400


@pytest.mark.parametrize("owner", sorted(RESERVED_OWNERS))
def test_rejects_reserved_owners_case_insensitively(owner: str) -> None:
    with pytest.raises(InvalidRepoUrl):
        parse_github_url(f"https://github.com/{owner}/thing")
    with pytest.raises(InvalidRepoUrl):
        parse_route_repo(owner.upper(), "thing")


@pytest.mark.parametrize("owner", ["api", "r", "badge", "mcp", "healthz", "docs"])
def test_rejects_reserved_route_owners(owner: str) -> None:
    with pytest.raises(InvalidRepoUrl):
        parse_route_repo(owner, "thing")


@pytest.mark.parametrize("name", [".", "..", "foo.git", "a/b", "a\\b", "", "x" * 101])
def test_route_repo_rejects_unsafe_names(name: str) -> None:
    with pytest.raises(InvalidRepoUrl):
        parse_route_repo("octocat", name)


def test_canonical_builder_validates_both_segments() -> None:
    assert canonical_github_url("octocat", "Hello-World") == (
        "https://github.com/octocat/Hello-World"
    )
    with pytest.raises(InvalidRepoUrl):
        canonical_github_url("api", "repo")
    with pytest.raises(InvalidRepoUrl):
        canonical_github_url("octocat", "../repo")
