from __future__ import annotations

import hashlib

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app.artifacts.base import ArtifactStore
from app.badge import BadgeStyle, render_badge
from app.errors import AppError
from app.urls import parse_route_repo

router = APIRouter()


def _store(request: Request) -> ArtifactStore:
    store = getattr(request.app.state, "artifact_store", None)
    if store is None:
        raise AppError("DEPENDENCY_UNAVAILABLE", "Artifact storage is unavailable.", 503)
    return store


def _if_none_match(request: Request, etag: str) -> bool:
    header = request.headers.get("if-none-match")
    if not header:
        return False
    return any(
        candidate.strip() in {"*", etag, f"W/{etag}"}
        for candidate in header.split(",")
    )


@router.get("/badge/{owner}/{repo}.svg")
async def badge_svg(
    owner: str,
    repo: str,
    request: Request,
    style: str | None = None,
) -> Response:
    parse_route_repo(owner, repo)
    if style is None:
        selected_style = BadgeStyle.FLAT_SQUARE
    else:
        try:
            selected_style = BadgeStyle(style)
        except ValueError as error:
            raise AppError(
                "INVALID_BADGE_STYLE",
                "Badge style must be flat or flat-square.",
                400,
            ) from error

    summary = await _store(request).get_latest_summary(owner, repo)
    body = render_badge(summary, selected_style)
    etag = f'"{hashlib.sha256(body).hexdigest()}"'
    headers = {
        "Cache-Control": "public, max-age=300",
        "ETag": etag,
        "X-Content-Type-Options": "nosniff",
    }
    if _if_none_match(request, etag):
        return Response(status_code=304, headers=headers)
    return Response(
        content=body,
        media_type="image/svg+xml; charset=utf-8",
        headers=headers,
    )
