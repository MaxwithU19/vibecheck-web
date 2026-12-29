from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from starlette.templating import Jinja2Templates

from app.errors import AppError
from app.github import GitHubPreflight
from app.models import ScanJob, ScanJobStatus
from app.services.scan_intake import SqlAlchemyJobRepository
from app.sse import parse_last_event_id, state_key, stream_job_events
from app.urls import parse_github_url

router = APIRouter()

_MAX_SCAN_BODY_BYTES = 16_384
_JOB_CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


def _service_unavailable() -> AppError:
    return AppError(
        "SERVICE_UNAVAILABLE",
        "Scan service is temporarily unavailable.",
        503,
    )


def _job_not_found() -> AppError:
    return AppError("JOB_NOT_FOUND", "Scan job was not found.", 404)


def _parse_job_id(value: str) -> UUID:
    try:
        return UUID(value)
    except ValueError as error:
        raise _job_not_found() from error


def _job_repository(request: Request) -> Any:
    repository = getattr(request.app.state, "job_repository", None)
    if repository is not None:
        return repository
    session_factory = getattr(request.app.state, "session_factory", None)
    if session_factory is None:
        raise _service_unavailable()
    return SqlAlchemyJobRepository(session_factory)


def _scan_intake(request: Request) -> Any:
    intake = getattr(request.app.state, "scan_intake", None)
    if intake is None:
        raise _service_unavailable()
    return intake


def _github_preflight(request: Request) -> Any:
    preflight = getattr(request.app.state, "github_preflight", None)
    if preflight is not None:
        return preflight
    settings = request.app.state.settings
    http_client = getattr(request.app.state, "http_client", None)
    redis = getattr(request.app.state, "redis", None)
    if http_client is None or redis is None:
        raise _service_unavailable()
    return GitHubPreflight(settings, http_client, redis)


def _redis(request: Request) -> Any:
    redis = getattr(request.app.state, "redis", None)
    if redis is None:
        raise _service_unavailable()
    return redis


def _valid_ip(value: str) -> str | None:
    candidate = value.strip()
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return None
    return candidate


def _client_ip(request: Request, trusted_proxy_hops: int) -> str:
    peer = request.client.host if request.client is not None else "unknown"
    if trusted_proxy_hops <= 0:
        return peer
    forwarded = request.headers.get("x-forwarded-for", "")
    if not forwarded:
        return peer
    parts = [part.strip() for part in forwarded.split(",") if part.strip()]
    if not parts:
        return peer
    parsed = [_valid_ip(part) for part in parts]
    if any(item is None for item in parsed):
        return peer
    addresses = [item for item in parsed if item is not None]
    if len(addresses) < trusted_proxy_hops:
        return peer
    return addresses[-trusted_proxy_hops]


def _ip_hash(request: Request) -> str:
    settings = request.app.state.settings
    client_ip = _client_ip(request, settings.trusted_proxy_hops)
    return hmac.new(
        settings.ip_hash_secret.encode("utf-8"),
        client_ip.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _invalid_request() -> AppError:
    return AppError(
        "INVALID_REQUEST",
        "Request body must contain only a repo_url string.",
        400,
    )


async def _scan_url(request: Request) -> str:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            announced = int(content_length)
        except ValueError:
            announced = 0
        if announced > _MAX_SCAN_BODY_BYTES:
            raise AppError(
                "REQUEST_TOO_LARGE",
                "Request body is too large.",
                413,
            )
    body = await request.body()
    if len(body) > _MAX_SCAN_BODY_BYTES:
        raise AppError(
            "REQUEST_TOO_LARGE",
            "Request body is too large.",
            413,
        )
    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise _invalid_request() from error
    if (
        not isinstance(payload, dict)
        or set(payload) != {"repo_url"}
        or not isinstance(payload["repo_url"], str)
    ):
        raise _invalid_request()
    return payload["repo_url"]


def _accepts_event_stream(value: str | None) -> bool:
    if value is None or not value.strip():
        return True
    for item in value.split(","):
        parts = [part.strip() for part in item.split(";")]
        media_type = parts[0].lower()
        quality = 1.0
        for parameter in parts[1:]:
            if parameter.lower().startswith("q="):
                try:
                    quality = float(parameter.split("=", 1)[1])
                except ValueError:
                    quality = 0.0
        if quality > 0 and media_type in {
            "text/event-stream",
            "text/*",
            "*/*",
        }:
            return True
    return False


def _events_url(job: ScanJob) -> str:
    return f"/api/jobs/{job.job_id}/events"


def _result_url(job: ScanJob) -> str:
    return f"/r/{job.repo.owner}/{job.repo.name}/{job.repo.short_sha}"


def _page_headers() -> dict[str, str]:
    return {
        "Cache-Control": "no-store",
        "Content-Security-Policy": _JOB_CSP,
    }


def _fallback_page(job: ScanJob) -> str:
    owner = html.escape(job.repo.owner)
    repo = html.escape(job.repo.name)
    short_sha = html.escape(job.repo.short_sha)
    status = html.escape(job.status.value)
    events_url = html.escape(_events_url(job))
    result_url = html.escape(_result_url(job))
    return (
        "<!doctype html>"
        '<html lang="en"><head><meta charset="utf-8">'
        f"<title>Scan {owner}/{repo}</title></head>"
        "<body><main>"
        f"<h1>{owner}/{repo}@{short_sha}</h1>"
        f'<p id="job-status" data-status="{status}">{status}</p>'
        f'<a href="{result_url}">Result</a>'
        f'<a href="{events_url}">Progress events</a>'
        "</main></body></html>"
    )


@router.post("/api/scans")
async def create_scan(request: Request) -> JSONResponse:
    repo_url = await _scan_url(request)
    parsed = parse_github_url(repo_url)
    repo = await _github_preflight(request).resolve(parsed.owner, parsed.name)
    result = await _scan_intake(request).prepare(repo, _ip_hash(request))
    status_code = 200 if result.disposition == "cached" else 202
    headers = {"Cache-Control": "no-store"}
    if status_code == 202:
        headers["Location"] = f"/jobs/{result.job.job_id}"
    return JSONResponse(
        status_code=status_code,
        content={
            "job_id": str(result.job.job_id),
            "status": result.job.status.value,
            "result_url": result.result_url,
            "events_url": _events_url(result.job),
        },
        headers=headers,
    )


@router.get("/jobs/{job_id}", response_model=None)
async def job_page(request: Request, job_id: str) -> Any:
    try:
        parsed_id = _parse_job_id(job_id)
        job = await _job_repository(request).get_job(parsed_id)
    except AppError as error:
        from app.routes.pages import render_error_page

        return render_error_page(request, error)
    if job is None:
        from app.routes.pages import render_error_page

        return render_error_page(request, _job_not_found())
    if job.status is ScanJobStatus.COMPLETE:
        return RedirectResponse(
            _result_url(job),
            status_code=303,
            headers={"Cache-Control": "no-store"},
        )

    context = {
        "job": job,
        "events_url": _events_url(job),
        "result_url": _result_url(job),
        "viewer_url": _result_url(job),
        "retry_url": f"/{job.repo.owner}/{job.repo.name}",
    }
    templates = getattr(request.app.state, "templates", None)
    if templates is None:
        template_path = Path(__file__).resolve().parents[1] / "templates" / "job.html"
        if template_path.is_file():
            templates = Jinja2Templates(directory=str(template_path.parent))
    if templates is not None:
        return templates.TemplateResponse(
            request=request,
            name="job.html",
            context=context,
            headers=_page_headers(),
        )
    return HTMLResponse(
        _fallback_page(job),
        headers=_page_headers(),
    )


@router.get("/api/jobs/{job_id}/events", response_model=None)
async def job_events(request: Request, job_id: str) -> StreamingResponse:
    if not _accepts_event_stream(request.headers.get("accept")):
        raise AppError(
            "NOT_ACCEPTABLE",
            "Event stream requires Accept: text/event-stream.",
            406,
        )
    parsed_id = _parse_job_id(job_id)
    repository = _job_repository(request)
    job = await repository.get_job(parsed_id)
    redis = _redis(request)
    if job is None and await redis.get(state_key(parsed_id)) is None:
        raise _job_not_found()

    last_event_id = parse_last_event_id(request.headers.get("last-event-id"))
    stream = stream_job_events(
        redis,
        parsed_id,
        last_event_id=last_event_id,
        keepalive_seconds=request.app.state.settings.sse_keepalive_seconds,
        initial_job=job,
    )
    return StreamingResponse(
        stream,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
