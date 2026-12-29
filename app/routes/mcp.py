from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import re
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from app.mcp.protocol import error_response, handle_jsonrpc
from app.mcp.tools import McpContext
from app.security.rate_limit import SlidingWindowLimiter

logger = logging.getLogger("vibecheck.mcp")
router = APIRouter()

_ORIGIN_PATTERN = re.compile(
    r"^(?P<scheme>https?)://(?P<host>[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)"
    r"(?::(?P<port>[0-9]{1,5}))?$"
)
_BASE_HEADERS = {"Cache-Control": "no-store"}
_ALLOW_HEADERS = {"Allow": "POST, OPTIONS", "Cache-Control": "no-store"}


@dataclass(frozen=True, slots=True)
class _TransportFailure(Exception):
    status_code: int
    code: str | int
    message: str
    headers: dict[str, str]


def _normalize_origin(value: str) -> str | None:
    if not value or not value.isascii():
        return None
    match = _ORIGIN_PATTERN.fullmatch(value)
    if match is None:
        return None
    scheme = match.group("scheme").lower()
    host = match.group("host").lower()
    if ".." in host:
        return None
    port_text = match.group("port")
    if port_text is None:
        return f"{scheme}://{host}"
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _cors_headers(request: Request, *, required: bool) -> dict[str, str]:
    raw_origin = request.headers.get("origin")
    if raw_origin is None:
        if required:
            raise _TransportFailure(403, "ORIGIN_FORBIDDEN", "Origin is required.", {})
        return {}
    normalized = _normalize_origin(raw_origin)
    allowed = request.app.state.settings.mcp_allowed_origin_set
    if normalized is None or normalized not in allowed:
        raise _TransportFailure(403, "ORIGIN_FORBIDDEN", "Origin is not allowed.", {})
    return {"Access-Control-Allow-Origin": raw_origin, "Vary": "Origin"}


def _error_headers(
    cors: dict[str, str],
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    return {**_BASE_HEADERS, **cors, **(extra or {})}


def _transport_failure_response(
    failure: _TransportFailure,
    cors: dict[str, str],
) -> JSONResponse:
    content = (
        error_response(failure.code)
        if isinstance(failure.code, int)
        else {"error": {"code": failure.code, "message": failure.message}}
    )
    return JSONResponse(
        status_code=failure.status_code,
        content=content,
        headers=_error_headers(cors, failure.headers),
    )


def _media_type_is_json(request: Request) -> bool:
    content_type = request.headers.get("content-type")
    if not content_type:
        return False
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type == "application/json"


def _accepts_json(request: Request) -> bool:
    accept = request.headers.get("accept")
    if accept is None:
        return True
    for item in accept.split(","):
        sections = [section.strip() for section in item.split(";")]
        media_type = sections[0].lower()
        quality = 1.0
        for section in sections[1:]:
            if section.lower().startswith("q="):
                try:
                    quality = float(section[2:])
                except ValueError:
                    quality = 0.0
        if quality <= 0:
            continue
        if media_type in {
            "application/json",
            "text/event-stream",
            "application/*",
            "*/*",
        }:
            return True
    return False


async def _read_body(request: Request, maximum: int) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except ValueError as error:
            raise _TransportFailure(
                400,
                "INVALID_CONTENT_LENGTH",
                "Content-Length is invalid.",
                {},
            ) from error
        if declared_length < 0:
            raise _TransportFailure(
                400,
                "INVALID_CONTENT_LENGTH",
                "Content-Length is invalid.",
                {},
            )
        if declared_length > maximum:
            raise _TransportFailure(
                413,
                "MCP_BODY_TOO_LARGE",
                "MCP request body exceeds the 64 KiB limit.",
                {},
            )

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > maximum:
            raise _TransportFailure(
                413,
                "MCP_BODY_TOO_LARGE",
                "MCP request body exceeds the 64 KiB limit.",
                {},
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _reject_json_constant(_value: str) -> None:
    raise ValueError("invalid JSON constant")


def _parse_json(raw_body: bytes) -> object:
    try:
        return json.loads(
            raw_body.decode("utf-8"),
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError) as error:
        raise _TransportFailure(
            400,
            -32700,
            "Parse error",
            {},
        ) from error


def _client_ip(request: Request, trusted_hops: int) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if trusted_hops > 0 and forwarded:
        candidates = [part.strip() for part in forwarded.split(",")]
        if len(candidates) >= trusted_hops:
            try:
                for candidate in candidates:
                    ipaddress.ip_address(candidate)
            except ValueError:
                pass
            else:
                return candidates[-trusted_hops]
    if request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


def _ip_hash(request: Request, secret: str, trusted_hops: int) -> str:
    client_ip = _client_ip(request, trusted_hops)
    return hmac.new(
        secret.encode("utf-8"),
        client_ip.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _first_state(request: Request, *names: str) -> Any:
    state = request.app.state
    for name in names:
        value = getattr(state, name, None)
        if value is not None:
            return value
    return None


def _build_context(request: Request) -> McpContext:
    settings = request.app.state.settings
    redis = getattr(request.app.state, "redis", None)
    limiter = _first_state(request, "mcp_rate_limiter", "rate_limiter")
    if limiter is None and redis is not None:
        limiter = SlidingWindowLimiter(redis)
    return McpContext(
        settings=settings,
        artifact_store=_first_state(request, "artifact_store", "artifacts"),
        preflight=_first_state(request, "github_preflight", "preflight"),
        scan_intake=_first_state(request, "scan_intake", "intake"),
        rate_limiter=limiter,
        redis=redis,
        ip_hash=_ip_hash(
            request,
            settings.ip_hash_secret,
            settings.trusted_proxy_hops,
        ),
    )


def _rpc_http_response(
    body: object,
    *,
    status_code: int,
    cors: dict[str, str],
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=body,
        headers=_error_headers(cors),
    )


@router.api_route("/mcp", methods=["GET", "DELETE"])
async def mcp_wrong_method() -> Response:
    return Response(status_code=405, headers=_ALLOW_HEADERS)


@router.options("/mcp")
async def mcp_options(request: Request) -> Response:
    try:
        cors = _cors_headers(request, required=True)
    except _TransportFailure as failure:
        return _transport_failure_response(failure, {})
    headers = {
        **_BASE_HEADERS,
        **cors,
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Protocol-Version",
    }
    return Response(status_code=204, headers=headers)


@router.post("/mcp")
async def mcp_post(request: Request) -> Response:
    try:
        cors = _cors_headers(request, required=False)
        if not _media_type_is_json(request):
            raise _TransportFailure(
                415,
                "UNSUPPORTED_MEDIA_TYPE",
                "Content-Type must be application/json.",
                {},
            )
        if not _accepts_json(request):
            raise _TransportFailure(
                406,
                "NOT_ACCEPTABLE",
                "Accept must include application/json or text/event-stream.",
                {},
            )
        raw_body = await _read_body(request, request.app.state.settings.mcp_max_body_bytes)
        payload = _parse_json(raw_body)
        if not isinstance(payload, dict):
            return _rpc_http_response(
                error_response(-32600),
                status_code=400,
                cors=cors,
            )

        context = _build_context(request)
        if context.rate_limiter is not None:
            decision = await context.rate_limiter.allow(
                "mcp",
                context.ip_hash,
                context.settings.mcp_rate_limit_per_minute,
                60,
            )
            if not decision.allowed:
                raise _TransportFailure(
                    429,
                    "RATE_LIMITED",
                    "Rate limit exceeded.",
                    {"Retry-After": str(max(0, decision.retry_after))},
                )

        response_body = await handle_jsonrpc(payload, context)
        if response_body is None:
            return Response(
                status_code=202,
                headers={**_BASE_HEADERS, **cors},
            )
        error_code = response_body.get("error", {}).get("code")
        status_code = 400 if error_code == -32600 else 200
        return _rpc_http_response(
            response_body,
            status_code=status_code,
            cors=cors,
        )
    except _TransportFailure as failure:
        return _transport_failure_response(failure, locals().get("cors", {}))
    except Exception as error:
        logger.error(
            "Unhandled MCP transport error",
            extra={"error_type": type(error).__name__},
        )
        return _rpc_http_response(
            error_response(-32603),
            status_code=500,
            cors=locals().get("cors", {}),
        )
