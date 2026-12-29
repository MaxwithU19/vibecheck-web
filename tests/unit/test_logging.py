from __future__ import annotations

import json
import logging

import pytest

from app.config import Settings
from app.logging import JsonFormatter, configure_logging, redact_value


def test_redact_value_handles_nested_structures() -> None:
    secrets = ("token-canary", "db-secret")
    value = {
        "message": "failed with token-canary and db-secret",
        "items": ["db-secret", {"nested": "prefix token-canary suffix"}],
        "count": 3,
    }

    redacted = redact_value(value, secrets)

    assert redacted == {
        "message": "failed with [REDACTED] and [REDACTED]",
        "items": ["[REDACTED]", {"nested": "prefix [REDACTED] suffix"}],
        "count": 3,
    }


def test_json_formatter_redacts_message_and_extras() -> None:
    record = logging.LogRecord(
        "vibecheck.test",
        logging.INFO,
        __file__,
        1,
        "connection token-canary failed",
        (),
        None,
    )
    record.request_id = "req-1"
    record.job_id = "job-1"
    record.detail = "db-secret"

    rendered = JsonFormatter(("token-canary", "db-secret")).format(record)
    payload = json.loads(rendered)

    assert payload["level"] == "INFO"
    assert payload["event"] == "connection [REDACTED] failed"
    assert payload["request_id"] == "req-1"
    assert payload["job_id"] == "job-1"
    assert payload["detail"] == "[REDACTED]"
    assert payload["timestamp"].endswith("Z")
    assert "token-canary" not in rendered
    assert "db-secret" not in rendered


def test_configure_logging_emits_redacted_json(
    settings: Settings, capsys: pytest.CaptureFixture[str]
) -> None:
    configured = settings.model_copy(update={"github_token": "secret-canary-value"})
    configure_logging(configured)
    logging.getLogger("vibecheck.test").info(
        "secret-canary-value", extra={"request_id": "r-1", "job_id": "j-1"}
    )
    output = capsys.readouterr().err
    payload = json.loads(output.strip().splitlines()[-1])

    assert "secret-canary-value" not in output
    assert "[REDACTED]" in payload["event"]
    assert payload["request_id"] == "r-1"
    assert payload["job_id"] == "j-1"


def test_production_app_configures_redacted_json_root_logging(settings: Settings) -> None:
    from app.main import create_production_app

    configured = settings.model_copy(update={"github_token": "secret-canary-value"})
    create_production_app(configured)

    handlers = [
        handler
        for handler in logging.getLogger().handlers
        if isinstance(handler.formatter, JsonFormatter)
        and "secret-canary-value" in handler.formatter.secrets
    ]
    assert handlers

    record = logging.LogRecord(
        "vibecheck.production",
        logging.ERROR,
        __file__,
        1,
        "failed with secret-canary-value",
        (),
        None,
    )
    payload = json.loads(handlers[-1].formatter.format(record))

    assert payload["level"] == "ERROR"
    assert payload["event"] == "failed with [REDACTED]"
