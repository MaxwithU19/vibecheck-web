from __future__ import annotations

from starlette.requests import Request

from app.routes.jobs import _client_ip as jobs_client_ip
from app.routes.mcp import _client_ip as mcp_client_ip

PROXY = "10.0.0.5"


def _request(forwarded: str | None, host: str = PROXY) -> Request:
    headers = []
    if forwarded is not None:
        headers.append((b"x-forwarded-for", forwarded.encode("latin-1")))
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": headers,
        "client": (host, 12345),
        "scheme": "http",
        "server": ("testserver", 80),
        "query_string": b"",
    }
    return Request(scope)


def test_hops_zero_ignores_forwarded_header() -> None:
    request = _request("1.2.3.4, 203.0.113.10")

    assert jobs_client_ip(request, 0) == PROXY
    assert mcp_client_ip(request, 0) == PROXY


def test_hops_one_separates_two_real_clients_behind_one_proxy() -> None:
    first = _request("203.0.113.10")
    second = _request("198.51.100.20")

    assert jobs_client_ip(first, 1) == "203.0.113.10"
    assert jobs_client_ip(second, 1) == "198.51.100.20"
    assert mcp_client_ip(first, 1) != mcp_client_ip(second, 1)


def test_hops_one_ignores_spoofed_left_entries() -> None:
    request = _request("1.2.3.4, 203.0.113.10")

    assert jobs_client_ip(request, 1) == "203.0.113.10"
    assert mcp_client_ip(request, 1) == "203.0.113.10"
