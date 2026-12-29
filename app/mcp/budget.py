from __future__ import annotations

import copy
import json
from typing import Any

MAX_RESPONSE_CHARACTERS = 32_000

_TOOL_KINDS = {
    "vibecheck_web_scan": "scan",
    "vibecheck_web_map": "map",
    "vibecheck_web_brief": "brief",
    "vibecheck_web_trace_flow": "trace",
    "scan": "scan",
    "map": "map",
    "brief": "brief",
    "trace": "trace",
}


def canonical_json(payload: object) -> str:
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def _size(payload: object) -> int:
    return len(canonical_json(payload))


def _fits(payload: object) -> bool:
    return _size(payload) <= MAX_RESPONSE_CHARACTERS


def _mark_truncated(payload: dict[str, Any]) -> None:
    payload["truncated"] = True
    payload["incomplete"] = True


def _trim_trailing_list(
    payload: dict[str, Any],
    container: dict[str, Any],
    key: str,
) -> bool:
    values = container.get(key)
    if not isinstance(values, list) or not values:
        return False
    original = list(values)
    if _fits(payload):
        return False

    low = 0
    high = len(original)
    while low < high:
        middle = (low + high + 1) // 2
        values[:] = original[:middle]
        if _fits(payload):
            low = middle
        else:
            high = middle - 1
    values[:] = original[:low]
    return len(values) != len(original)


def _clear_list(payload: dict[str, Any], container: dict[str, Any], key: str) -> bool:
    values = container.get(key)
    if not isinstance(values, list) or not values or _fits(payload):
        return False
    values.clear()
    return True


def _strip_item_key(container: dict[str, Any], key: str, item_key: str) -> bool:
    values = container.get(key)
    if not isinstance(values, list):
        return False
    changed = False
    for item in values:
        if isinstance(item, dict) and item_key in item:
            item.pop(item_key, None)
            changed = True
    return changed


def _clear_key(payload: dict[str, Any], container: dict[str, Any], key: str) -> bool:
    if key not in container or _fits(payload):
        return False
    value = container[key]
    if value in (None, "", [], {}):
        return False
    container[key] = [] if isinstance(value, list) else None
    return True


def _truncate_strings(value: Any, limit: int) -> bool:
    changed = False
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, str) and len(item) > limit:
                value[key] = item[:limit]
                changed = True
            else:
                changed = _truncate_strings(item, limit) or changed
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, str) and len(item) > limit:
                value[index] = item[:limit]
                changed = True
            else:
                changed = _truncate_strings(item, limit) or changed
    return changed


def _finalize(payload: dict[str, Any], data: dict[str, Any]) -> None:
    _truncate_strings(payload, 64)
    if _fits(payload):
        return

    for key in sorted(list(data)):
        if key in {"target", "match", "node"}:
            continue
        if _fits(payload):
            return
        data[key] = [] if isinstance(data[key], list) else {"truncated": True}
    if not _fits(payload):
        payload["data"] = {"truncated": True}


def enforce_budget(payload: dict[str, Any], tool: str) -> dict[str, Any]:
    """Return a deterministic, budgeted copy of one MCP tool payload."""

    kind = _TOOL_KINDS.get(tool, "scan")
    result = copy.deepcopy(payload)
    if _fits(result):
        return result

    _mark_truncated(result)
    data = result.get("data")
    if not isinstance(data, dict):
        data = {}
        result["data"] = data

    if _fits(result):
        return result

    if kind == "scan":
        _trim_trailing_list(result, data, "findings")
        if not _fits(result):
            _strip_item_key(data, "findings", "snippet")
        if not _fits(result):
            values = data.get("warnings")
            if isinstance(values, list):
                for index, warning in enumerate(values):
                    if isinstance(warning, str) and len(warning) > 120:
                        values[index] = warning[:120]
            _trim_trailing_list(result, data, "warnings")
    elif kind == "map":
        for key in ("findings", "flows", "edges", "clusters"):
            _clear_list(result, data, key)
            if _fits(result):
                break
        if not _fits(result):
            _trim_trailing_list(result, data, "nodes")
    elif kind == "brief":
        for key in ("questions", "reading_tour", "reading_steps", "flows"):
            _trim_trailing_list(result, data, key)
            if _fits(result):
                break
        if not _fits(result):
            for limit in (512, 256, 128, 64):
                _truncate_strings(result, limit)
                if _fits(result):
                    break
        if not _fits(result):
            _clear_key(result, data, "mermaid")
        if not _fits(result):
            _trim_trailing_list(result, data, "warnings")
    elif kind == "trace":
        for key in ("findings", "flows", "edges"):
            _clear_list(result, data, key)
            if _fits(result):
                break
        if not _fits(result):
            _trim_trailing_list(result, data, "downstream")
        if not _fits(result):
            _trim_trailing_list(result, data, "upstream")

    if not _fits(result):
        _finalize(result, data)
    return result
