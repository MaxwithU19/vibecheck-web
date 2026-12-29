from __future__ import annotations

import copy
import logging
from typing import Any

from app.mcp.tools import TOOL_SCHEMAS, McpContext, execute_tool

logger = logging.getLogger("vibecheck.mcp")

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2026-07-28")
INSTRUCTIONS = (
    "Scan public GitHub repositories with VibeCheck. Results are read-only and "
    "bounded to 32000 characters."
)
SERVER_INFO = {"name": "vibecheck-web", "version": "1.0.0"}

_ERROR_MESSAGES = {
    -32700: "Parse error",
    -32600: "Invalid Request",
    -32601: "Method not found",
    -32602: "Invalid params",
    -32603: "Internal error",
}


def error_response(code: int, request_id: object = None) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": code,
            "message": _ERROR_MESSAGES[code],
        },
    }


def success_response(request_id: object, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _capabilities() -> dict[str, Any]:
    return {"tools": {"listChanged": False}}


def _valid_request_id(value: object) -> bool:
    if isinstance(value, bool):
        return False
    return value is None or isinstance(value, (str, int, float))


def _empty_object_params(params: object) -> bool:
    return params is None or (isinstance(params, dict) and not params)


async def handle_jsonrpc(
    message: object,
    context: McpContext,
) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 object. Notifications return ``None``."""

    if not isinstance(message, dict):
        return error_response(-32600)

    has_id = "id" in message
    request_id = message.get("id")
    if has_id and not _valid_request_id(request_id):
        return error_response(-32600)

    if message.get("jsonrpc") != "2.0":
        return error_response(-32600)

    method = message.get("method")
    if not isinstance(method, str):
        return error_response(-32600)

    params = message.get("params")
    if params is not None and not isinstance(params, (dict, list)):
        return error_response(-32600)

    if not has_id:
        return None

    try:
        if method == "initialize":
            if not isinstance(params, dict) or params.get("protocolVersion") != "2025-06-18":
                return error_response(-32602, request_id)
            return success_response(
                request_id,
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": _capabilities(),
                    "serverInfo": SERVER_INFO,
                    "instructions": INSTRUCTIONS,
                },
            )

        if method == "server/discover":
            if not _empty_object_params(params):
                return error_response(-32602, request_id)
            return success_response(
                request_id,
                {
                    "protocolVersion": "2026-07-28",
                    "supportedProtocolVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                    "capabilities": _capabilities(),
                    "serverInfo": SERVER_INFO,
                    "instructions": INSTRUCTIONS,
                },
            )

        if method == "tools/list":
            if not _empty_object_params(params):
                return error_response(-32602, request_id)
            return success_response(request_id, {"tools": copy.deepcopy(list(TOOL_SCHEMAS))})

        if method == "tools/call":
            if not isinstance(params, dict):
                return error_response(-32602, request_id)
            tool_name = params.get("name")
            if not isinstance(tool_name, str):
                return error_response(-32602, request_id)
            arguments = params.get("arguments", {})
            result = await execute_tool(tool_name, arguments, context)
            return success_response(request_id, result.model_dump(by_alias=True))

        if method in {"ping", "notifications/initialized"}:
            if not _empty_object_params(params):
                return error_response(-32602, request_id)
            return success_response(request_id, {})

        return error_response(-32601, request_id)
    except Exception as error:
        logger.error(
            "Unhandled MCP JSON-RPC error",
            extra={"method": method, "error_type": type(error).__name__},
        )
        return error_response(-32603, request_id)
