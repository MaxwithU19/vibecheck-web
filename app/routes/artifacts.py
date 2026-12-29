from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, Response

from app.errors import AppError
from app.models import ArtifactKind
from app.routes.pages import _get_artifact_store, render_error_page
from app.urls import parse_route_repo

router = APIRouter()

_SHA_PATTERN = re.compile(r"^[0-9a-f]{7}$")
_HTML_KINDS = frozenset(
    {
        ArtifactKind.REPORT_HTML,
        ArtifactKind.MAP_HTML,
        ArtifactKind.BRIEF_HTML,
    }
)
_BRIDGE_PATH = Path(__file__).resolve().parents[1] / "static" / "artifact-bridge.js"
_BRIDGE_SCRIPT = _BRIDGE_PATH.read_text(encoding="utf-8")


def _artifact_csp(primary_origin: str) -> str:
    return (
        "default-src 'none'; img-src data: blob:; style-src 'unsafe-inline'; "
        "script-src 'unsafe-inline'; font-src data:; connect-src 'none'; "
        "frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; "
        f"frame-ancestors {primary_origin}"
    )


def _artifact_headers(settings: Any) -> dict[str, str]:
    return {
        "Content-Security-Policy": _artifact_csp(settings.primary_origin),
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Resource-Policy": (
            "cross-origin" if settings.artifact_origin else "same-origin"
        ),
        "Permissions-Policy": (
            "clipboard-read=(), camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        ),
        "Cache-Control": "public, max-age=300",
    }


def _inject_clipboard_bridge(body: bytes) -> bytes:
    try:
        html = body.decode("utf-8")
    except UnicodeDecodeError:
        return body
    script = f"\n<script data-vibecheck-bridge>{_BRIDGE_SCRIPT}</script>\n"
    closing_body = html.lower().rfind("</body>")
    if closing_body >= 0:
        html = f"{html[:closing_body]}{script}{html[closing_body:]}"
    else:
        html = f"{html}{script}"
    return html.encode("utf-8")


def _etag_matches(header: str | None, etag: str) -> bool:
    if not header:
        return False
    for candidate in header.split(","):
        normalized = candidate.strip()
        if normalized == "*" or normalized.removeprefix("W/") == etag:
            return True
    return False


async def _load_artifact(
    request: Request,
    owner: str,
    repo: str,
    short_sha: str,
    kind: ArtifactKind,
) -> Any:
    store = _get_artifact_store(request)
    summary = await store.get_latest_summary(owner, repo)
    if summary is None or summary.short_sha != short_sha:
        raise AppError("ARTIFACT_NOT_FOUND", "Artifact was not found.", 404)
    payload = await store.get_artifact(owner, repo, summary.sha, kind)
    if payload is None:
        raise AppError("ARTIFACT_NOT_FOUND", "Artifact was not found.", 404)
    return payload


@router.get("/artifacts/{owner}/{repo}/{short_sha}/{kind}", response_model=None)
async def get_artifact(
    request: Request,
    owner: str,
    repo: str,
    short_sha: str,
    kind: str,
) -> Response | HTMLResponse:
    try:
        parsed = parse_route_repo(owner, repo)
        if _SHA_PATTERN.fullmatch(short_sha) is None:
            raise AppError(
                "INVALID_SHA",
                "Commit SHA must be seven lowercase hexadecimal characters.",
                400,
            )
        try:
            artifact_kind = ArtifactKind(kind)
        except ValueError as error:
            raise AppError(
                "INVALID_ARTIFACT_KIND",
                "Artifact kind is not supported.",
                400,
            ) from error

        payload = await _load_artifact(
            request,
            parsed.owner,
            parsed.name,
            short_sha,
            artifact_kind,
        )
        settings = request.app.state.settings
        headers = _artifact_headers(settings)
        etag = f'"{payload.etag}"'
        headers["ETag"] = etag
        if _etag_matches(request.headers.get("if-none-match"), etag):
            return Response(status_code=304, headers=headers)

        body = payload.body
        if artifact_kind in _HTML_KINDS:
            body = _inject_clipboard_bridge(body)
        return Response(
            content=body,
            status_code=200,
            media_type=payload.media_type,
            headers=headers,
        )
    except AppError as error:
        return render_error_page(request, error)
