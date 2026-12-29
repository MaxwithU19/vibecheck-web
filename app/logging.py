from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

from app.config import Settings

_RESERVED_RECORD_KEYS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)


def redact_value(value: Any, secrets: tuple[str, ...] | list[str] | set[str]) -> Any:
    """Recursively replace configured secret values with a fixed marker."""
    ordered = sorted({secret for secret in secrets if secret}, key=len, reverse=True)

    def redact(item: Any) -> Any:
        if isinstance(item, str):
            redacted = item
            for secret in ordered:
                redacted = redacted.replace(secret, "[REDACTED]")
            return redacted
        if isinstance(item, bytes):
            return redact(item.decode("utf-8", errors="replace"))
        if isinstance(item, dict):
            return {
                redact(key) if isinstance(key, str) else key: redact(entry)
                for key, entry in item.items()
            }
        if isinstance(item, list):
            return [redact(entry) for entry in item]
        if isinstance(item, tuple):
            return tuple(redact(entry) for entry in item)
        if isinstance(item, set):
            return {redact(entry) for entry in item}
        if item is None or isinstance(item, (bool, int, float)):
            return item
        return redact(str(item))

    return redact(value)


class JsonFormatter(logging.Formatter):
    def __init__(self, secrets: tuple[str, ...] = ()) -> None:
        super().__init__()
        self.secrets = secrets

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created, tz=UTC).isoformat()
        if timestamp.endswith("+00:00"):
            timestamp = timestamp.removesuffix("+00:00") + "Z"
        payload: dict[str, Any] = {
            "timestamp": timestamp,
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
            "request_id": getattr(record, "request_id", None),
            "job_id": getattr(record, "job_id", None),
        }
        for key, value in record.__dict__.items():
            if key in _RESERVED_RECORD_KEYS or key.startswith("_") or key in payload:
                continue
            payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(
            redact_value(payload, self.secrets),
            ensure_ascii=False,
            separators=(",", ":"),
        )


def configure_logging(settings: Settings) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter(settings.secret_values))
    setattr(handler, "_vibecheck_json_handler", True)

    root = logging.getLogger()
    for existing in list(root.handlers):
        if getattr(existing, "_vibecheck_json_handler", False):
            root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(settings.log_level.value)
