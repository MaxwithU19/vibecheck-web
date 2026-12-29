from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, ValidationError

from app.errors import AppError
from app.github import GitHubPreflight
from app.models import ArtifactKind, RepoSummary, ScanJob, ScanJobStatus
from app.services.scan_intake import SqlAlchemyJobRepository
from app.urls import RESERVED_OWNERS, parse_github_url, parse_route_repo

router = APIRouter()

_TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

_SHA_PATTERN = re.compile(r"^[0-9a-f]{7}$")
_MAX_SCAN_REQUEST_BYTES = 65_536

DEMO_REPOS = (
    ("octocat", "Hello-World", "A small public fixture for a first scan."),
    ("pallets", "flask", "A mature Python web framework."),
    ("fastapi", "fastapi", "A modern typed Python API framework."),
)
TRUST_POINTS = (
    "Public GitHub repositories only",
    "Deterministic, AI-free scans",
    "Opaque-origin artifact sandbox",
)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str


def _format_timestamp(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


templates.env.filters["utc_timestamp"] = _format_timestamp


def _primary_csp(settings: Any) -> str:
    frame_sources = "'self'"
    if settings.artifact_origin:
        frame_sources = f"'self' {settings.artifact_origin}"
    return (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; connect-src 'self'; "
        f"frame-src {frame_sources}; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    )


def _no_store_headers() -> dict[str, str]:
    return {"Cache-Control": "no-store"}


def _html_response(
    request: Request,
    template: str,
    context: dict[str, Any],
    *,
    status_code: int = 200,
    extra_headers: dict[str, str] | None = None,
) -> HTMLResponse:
    settings = request.app.state.settings
    response = templates.TemplateResponse(
        request=request,
        name=template,
        context={"request": request, **context},
        status_code=status_code,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = _primary_csp(settings)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    for name, value in (extra_headers or {}).items():
        response.headers[name] = value
    return response


def render_error_page(request: Request, error: AppError) -> HTMLResponse:
    return _html_response(
        request,
        "error.html",
        {"title": error.code.replace("_", " ").title(), "error": error},
        status_code=error.status_code,
        extra_headers=error.headers,
    )


def _get_artifact_store(request: Request) -> Any:
    state = request.app.state
    store = getattr(state, "artifact_store", None) or getattr(state, "store", None)
    if store is None:
        raise AppError(
            "ARTIFACT_STORE_UNAVAILABLE",
            "Artifact storage is unavailable.",
            503,
        )
    return store


def _get_preflight(request: Request) -> Any:
    state = request.app.state
    preflight = getattr(state, "github_preflight", None) or getattr(state, "preflight", None)
    if preflight is not None:
        return preflight
    redis = getattr(state, "redis", None)
    if hasattr(redis, "client"):
        redis = redis.client
    http_client = getattr(state, "http_client", None)
    if http_client is None or redis is None:
        raise AppError("SERVICE_UNAVAILABLE", "Scanning is temporarily unavailable.", 503)
    return GitHubPreflight(state.settings, http_client, redis)


def _get_intake(request: Request) -> Any:
    state = request.app.state
    intake = getattr(state, "scan_intake", None) or getattr(state, "intake", None)
    if intake is None:
        raise AppError("SERVICE_UNAVAILABLE", "Scanning is temporarily unavailable.", 503)
    return intake


def _get_job_repository(request: Request) -> Any | None:
    state = request.app.state
    repository = getattr(state, "job_repository", None)
    if repository is not None:
        return repository
    session_factory = getattr(state, "session_factory", None)
    if session_factory is not None:
        return SqlAlchemyJobRepository(session_factory)
    return None


def _client_ip(request: Request, *, trusted_proxy_hops: int) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if trusted_proxy_hops > 0 and forwarded:
        chain = [part.strip() for part in forwarded.split(",") if part.strip()]
        if len(chain) >= trusted_proxy_hops:
            return chain[-trusted_proxy_hops]
    if request.client is None:
        return "unknown"
    return request.client.host


def _ip_hash(request: Request) -> str:
    settings = request.app.state.settings
    address = _client_ip(request, trusted_proxy_hops=settings.trusted_proxy_hops)
    return hmac.new(
        settings.ip_hash_secret.encode("utf-8"),
        address.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _viewer_url(owner: str, repo: str, short_sha: str) -> str:
    return f"/r/{owner}/{repo}/{short_sha}"


def _redirect(url: str, status_code: int) -> RedirectResponse:
    return RedirectResponse(
        url=url,
        status_code=status_code,
        headers=_no_store_headers(),
    )


async def _read_scan_request(request: Request) -> ScanRequest:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            length = int(content_length)
        except ValueError as error:
            raise AppError("INVALID_REQUEST", "Request body is invalid.", 400) from error
        if length > _MAX_SCAN_REQUEST_BYTES:
            raise AppError("REQUEST_TOO_LARGE", "Request body is too large.", 413)
    body = await request.body()
    if len(body) > _MAX_SCAN_REQUEST_BYTES:
        raise AppError("REQUEST_TOO_LARGE", "Request body is too large.", 413)
    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AppError("INVALID_REQUEST", "Request body must be valid JSON.", 400) from error
    if not isinstance(payload, dict):
        raise AppError("INVALID_REQUEST", "Request body must be a JSON object.", 400)
    try:
        return ScanRequest.model_validate(payload)
    except ValidationError as error:
        raise AppError("INVALID_REQUEST", "Request body must contain only a url.", 400) from error


async def _get_job(request: Request, job_id: UUID) -> ScanJob:
    repository = _get_job_repository(request)
    job = await repository.get_job(job_id) if repository is not None else None
    if job is None:
        store = _get_artifact_store(request)
        getter = getattr(store, "get_job", None)
        if callable(getter):
            job = await getter(job_id)
    if job is None:
        raise AppError("JOB_NOT_FOUND", "Scan job was not found.", 404)
    return job


def _parse_job_id(raw_job_id: str) -> UUID:
    try:
        return UUID(raw_job_id)
    except (ValueError, AttributeError) as error:
        raise AppError("JOB_NOT_FOUND", "Scan job was not found.", 404) from error


@router.get("/", response_class=HTMLResponse)
async def landing(request: Request) -> HTMLResponse:
    return _html_response(
        request,
        "landing.html",
        {
            "title": "VibeCheck Web — see what a repository is ready for",
            "demo_repos": DEMO_REPOS,
            "trust_points": TRUST_POINTS,
        },
    )


@router.post("/api/scans")
async def create_scan(request: Request) -> JSONResponse:
    scan_request = await _read_scan_request(request)
    parsed = parse_github_url(scan_request.url)
    preflight = _get_preflight(request)
    repo = await preflight.resolve(parsed.owner, parsed.name)
    intake = _get_intake(request)
    result = await intake.prepare(repo, _ip_hash(request))

    status_code = 200 if result.disposition == "cached" else 202
    headers = _no_store_headers()
    if status_code == 202:
        headers["Location"] = f"/jobs/{result.job.job_id}"
    return JSONResponse(
        status_code=status_code,
        content={
            "job_id": str(result.job.job_id),
            "status": result.job.status.value,
            "result_url": result.result_url,
            "events_url": f"/api/jobs/{result.job.job_id}/events",
        },
        headers=headers,
    )


@router.get("/jobs/{job_id}", response_class=HTMLResponse, response_model=None)
async def job_progress(request: Request, job_id: str) -> HTMLResponse | RedirectResponse:
    try:
        parsed_job_id = _parse_job_id(job_id)
        job = await _get_job(request, parsed_job_id)
        viewer_url = _viewer_url(job.repo.owner, job.repo.name, job.repo.short_sha)
        if job.status == ScanJobStatus.COMPLETE:
            return _redirect(viewer_url, 303)
        if job.status == ScanJobStatus.EXPIRED:
            raise AppError("SCAN_EXPIRED", "This scan has expired.", 410)
        return _html_response(
            request,
            "job.html",
            {
                "title": f"Scanning {job.repo.owner}/{job.repo.name} — VibeCheck Web",
                "job": job,
                "events_url": f"/api/jobs/{job.job_id}/events",
                "viewer_url": viewer_url,
                "retry_url": f"/{job.repo.owner}/{job.repo.name}",
            },
        )
    except AppError as error:
        return render_error_page(request, error)


@router.get("/r/{owner}/{repo}/{short_sha}", response_class=HTMLResponse)
async def viewer(
    request: Request,
    owner: str,
    repo: str,
    short_sha: str,
) -> HTMLResponse:
    try:
        parsed = parse_route_repo(owner, repo)
        if _SHA_PATTERN.fullmatch(short_sha) is None:
            raise AppError(
                "INVALID_SHA",
                "Commit SHA must be seven lowercase hexadecimal characters.",
                400,
            )
        store = _get_artifact_store(request)
        summary = await store.get_latest_summary(parsed.owner, parsed.name)
        if summary is None or summary.short_sha != short_sha:
            raise AppError("SCAN_NOT_FOUND", "No completed scan was found for this commit.", 404)
        return _render_viewer(request, summary)
    except AppError as error:
        return render_error_page(request, error)


def _render_viewer(request: Request, summary: RepoSummary) -> HTMLResponse:
    settings = request.app.state.settings
    owner = summary.owner
    repo = summary.repo
    share_url = f"{settings.primary_origin}{_viewer_url(owner, repo, summary.short_sha)}"
    artifact_base = (
        f"{settings.artifact_origin}/artifacts/{owner}/{repo}/{summary.short_sha}"
        if settings.artifact_origin
        else f"/artifacts/{owner}/{repo}/{summary.short_sha}"
    )
    primary_artifact_base = f"/artifacts/{owner}/{repo}/{summary.short_sha}"
    tabs = (
        ("report", "Report", "Findings and remediation report", ArtifactKind.REPORT_HTML),
        ("map", "Map", "Architecture and dependency map", ArtifactKind.MAP_HTML),
        ("brief", "Brief", "Launch readiness brief", ArtifactKind.BRIEF_HTML),
    )
    tab_context = [
        {
            "id": key,
            "label": label,
            "title": title,
            "kind": kind.value,
            "src": f"{artifact_base}/{kind.value}",
        }
        for key, label, title, kind in tabs
    ]
    lens_badges = (
        ("Reliability", summary.lens_scores.reliability),
        ("Boundaries", summary.lens_scores.boundaries),
        ("Architecture", summary.lens_scores.architecture),
        ("Ops", summary.lens_scores.ops),
    )
    badge_markdown = (
        f"[![VibeCheck readiness]({settings.primary_origin}/badge/{owner}/{repo}.svg)]({share_url})"
    )
    severity = summary.severity_counts
    return _html_response(
        request,
        "viewer.html",
        {
            "title": f"{owner}/{repo}@{summary.short_sha} — VibeCheck Web",
            "summary": summary,
            "share_url": share_url,
            "repo_url": f"https://github.com/{owner}/{repo}",
            "commit_url": f"https://github.com/{owner}/{repo}/commit/{summary.sha}",
            "prompt_url": f"{primary_artifact_base}/prompt.md",
            "mmd_url": f"{primary_artifact_base}/map.mmd",
            "badge_markdown": badge_markdown,
            "tabs": tab_context,
            "lens_badges": lens_badges,
            "severity_items": (
                ("Fix now", severity.fix_now),
                ("Fix soon", severity.fix_soon),
                ("Minor", severity.minor),
            ),
            "artifact_origin": settings.artifact_origin,
            "rescan_url": f"/{owner}/{repo}",
        },
    )


@router.get("/{owner}/{repo}", response_class=HTMLResponse, response_model=None)
async def repo_url_swap(
    request: Request,
    owner: str,
    repo: str,
) -> HTMLResponse | RedirectResponse:
    try:
        if owner.lower() in RESERVED_OWNERS:
            raise AppError("NOT_FOUND", "Page not found.", 404)
        parsed = parse_route_repo(owner, repo)
        preflight = _get_preflight(request)
        repo_ref = await preflight.resolve(parsed.owner, parsed.name)
        intake = _get_intake(request)
        result = await intake.prepare(repo_ref, _ip_hash(request))
        if result.disposition == "cached":
            return _redirect(result.result_url, 302)
        return _redirect(f"/jobs/{result.job.job_id}", 303)
    except AppError as error:
        return render_error_page(request, error)
