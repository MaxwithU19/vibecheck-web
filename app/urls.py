from __future__ import annotations

import re
from dataclasses import dataclass

from app.errors import AppError

RESERVED_OWNERS = frozenset(
    {
        "api",
        "r",
        "badge",
        "mcp",
        "healthz",
        "readyz",
        "static",
        "docs",
        "redoc",
        "openapi.json",
        "jobs",
        "artifacts",
        "favicon.ico",
    }
)

_OWNER_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_CANONICAL_PREFIX = "https://github.com/"


class InvalidRepoUrl(AppError):
    def __init__(self) -> None:
        super().__init__(
            "INVALID_REPO_URL",
            "Repository URL must be a canonical public GitHub URL.",
            400,
        )


@dataclass(frozen=True, slots=True)
class RepoRefInput:
    owner: str
    name: str


def _validate_owner(owner: str) -> str:
    if (
        not isinstance(owner, str)
        or owner.lower() in RESERVED_OWNERS
        or _OWNER_PATTERN.fullmatch(owner) is None
    ):
        raise InvalidRepoUrl()
    return owner


def _validate_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or name in {".", ".."}
        or name.lower().endswith(".git")
        or _REPO_PATTERN.fullmatch(name) is None
    ):
        raise InvalidRepoUrl()
    return name


def _reject_unsafe_characters(value: str) -> None:
    if not value or not value.isascii():
        raise InvalidRepoUrl()
    for character in value:
        codepoint = ord(character)
        if (
            codepoint < 0x20
            or codepoint == 0x7F
            or character.isspace()
            or character in {"\\", "%", "?", "#", "@"}
        ):
            raise InvalidRepoUrl()


def parse_route_repo(owner: str, repo: str) -> RepoRefInput:
    _reject_unsafe_characters(owner)
    _reject_unsafe_characters(repo)
    return RepoRefInput(owner=_validate_owner(owner), name=_validate_name(repo))


def parse_github_url(value: str) -> RepoRefInput:
    if not isinstance(value, str):
        raise InvalidRepoUrl()
    _reject_unsafe_characters(value)
    if not value.startswith(_CANONICAL_PREFIX):
        raise InvalidRepoUrl()

    remainder = value.removeprefix(_CANONICAL_PREFIX)
    segments = remainder.split("/")
    if len(segments) != 2 or any(not segment for segment in segments):
        raise InvalidRepoUrl()
    return parse_route_repo(segments[0], segments[1])


def canonical_github_url(owner: str, name: str) -> str:
    validated = parse_route_repo(owner, name)
    return f"https://github.com/{validated.owner}/{validated.name}"
