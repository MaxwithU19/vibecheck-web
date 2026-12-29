from __future__ import annotations

import hashlib
import re

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app.artifacts.base import ArtifactStore
from app.errors import AppError
from app.models import ArtifactKind, RepoSummary
from app.raw import assemble_markdown, sanitize_mermaid
from app.urls import parse_route_repo

router = APIRouter()

_SHA_PATTERN = re.compile(r"^[0-9a-f]{7}$")


def _store(request: Request) -> ArtifactStore:
    store = getattr(request.app.state, "artifact_store", None)
    if store is None:
        raise AppError("DEPENDENCY_UNAVAILABLE", "Artifact storage is unavailable.", 503)
    return store


def _etag(body: bytes) -> str:
    return f'"{hashlib.sha256(body).hexdigest()}"'


def _if_none_match(request: Request, etag: str) -> bool:
    header = request.headers.get("if-none-match")
    if not header:
        return False
    return any(
        candidate.strip() in {"*", etag, f"W/{etag}"}
        for candidate in header.split(",")
    )


async def _latest(request: Request, owner: str, repo: str) -> RepoSummary:
    store = _store(request)
    summary = await store.get_latest_summary(owner, repo)
    if summary is None:
        raise AppError("SCAN_NOT_FOUND", "No completed scan is available for this repository.", 404)
    return summary


async def _summary(request: Request, owner: str, repo: str, short_sha: str) -> RepoSummary:
    store = _store(request)
    summary = await store.get_summary(owner, repo, short_sha)
    if summary is None:
        raise AppError("SCAN_NOT_FOUND", "No completed scan exists for this commit.", 404)
    return summary


async def _artifact(
    request: Request,
    *,
    owner: str,
    repo: str,
    sha: str,
    kind: ArtifactKind,
) -> bytes:
    payload = await _store(request).get_artifact(owner, repo, sha, kind)
    if payload is None:
        raise AppError("ARTIFACT_EXPIRED", "The requested artifact is no longer available.", 410)
    return payload.body


@router.get("/api/r/{owner}/{repo}/{short_sha}/summary.json")
async def summary_json(owner: str, repo: str, short_sha: str, request: Request) -> Response:
    parse_route_repo(owner, repo)
    if _SHA_PATTERN.fullmatch(short_sha) is None:
        raise AppError("INVALID_SHA", "Short SHA must be seven lowercase hex characters.", 400)

    summary = await _summary(request, owner, repo, short_sha)

    body = summary.model_dump_json().encode("utf-8")
    etag = _etag(body)
    headers = {
        "Cache-Control": "public, max-age=300",
        "ETag": etag,
        "X-Content-Type-Options": "nosniff",
    }
    if _if_none_match(request, etag):
        return Response(status_code=304, headers=headers)
    return Response(
        content=body,
        media_type="application/json",
        headers=headers,
    )


@router.get("/{owner}/{repo}.md")
async def raw_markdown(owner: str, repo: str, request: Request) -> Response:
    parse_route_repo(owner, repo)
    summary = await _latest(request, owner, repo)
    prompt = await _artifact(
        request,
        owner=owner,
        repo=repo,
        sha=summary.sha,
        kind=ArtifactKind.PROMPT_MD,
    )
    brief = await _artifact(
        request,
        owner=owner,
        repo=repo,
        sha=summary.sha,
        kind=ArtifactKind.BRIEF_MD,
    )
    body = assemble_markdown(prompt, brief)
    return Response(
        content=body,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": "inline",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{owner}/{repo}.mmd")
async def raw_mermaid(owner: str, repo: str, request: Request) -> Response:
    parse_route_repo(owner, repo)
    summary = await _latest(request, owner, repo)
    body = await _artifact(
        request,
        owner=owner,
        repo=repo,
        sha=summary.sha,
        kind=ArtifactKind.MAP_MMD,
    )
    sanitized = sanitize_mermaid(sanitize_mermaid(body)).encode("utf-8")
    return Response(
        content=sanitized,
        media_type="text/plain; charset=utf-8",
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": f'inline; filename="{owner}-{repo}.mmd"',
            "X-Content-Type-Options": "nosniff",
        },
    )
