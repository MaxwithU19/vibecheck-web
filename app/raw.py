from __future__ import annotations

import re

from app.artifacts.base import ArtifactError

MAX_MARKDOWN_BYTES = 8 * 1024 * 1024
MAX_MERMAID_BYTES = 65_536
MARKDOWN_SEPARATOR = b"\n\n---\n\n"

_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_DIRECTIVE = re.compile(r"%%\{.*?\}%%", re.DOTALL)
_COMMENT_LINE = re.compile(r"^[ \t]*%%[^\n]*(?:\n|$)", re.MULTILINE)
_ACTIVE_TAG = re.compile(r"<\s*/?\s*(?:script|iframe|object|embed|svg)\b", re.IGNORECASE)
_EVENT_HANDLER = re.compile(r"\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE)
_CLICK_DIRECTIVE = re.compile(r"^[ \t]*click\b", re.IGNORECASE | re.MULTILINE)
_EXTERNAL_REFERENCE = re.compile(
    r"(?:https?://|www\.|href\s*=|javascript:)",
    re.IGNORECASE,
)
_NON_FLOWCHART_HEADER = re.compile(
    r"^[ \t]*(?:sequenceDiagram|classDiagram|stateDiagram(?:-v2)?|erDiagram|"
    r"journey|gantt|pie|quadrantChart|requirementDiagram|gitGraph|mindmap|"
    r"timeline|sankey-beta|xychart-beta)\b",
    re.IGNORECASE | re.MULTILINE,
)
_FLOWCHART_HEADER = re.compile(
    r"^[ \t]*(?:flowchart|graph)\b(?:[ \t]+[A-Za-z0-9_-]+)?[ \t]*;?",
    re.IGNORECASE,
)


def _artifact_error(message: str, status_code: int = 400) -> ArtifactError:
    return ArtifactError(message, code="INVALID_ARTIFACT", status_code=status_code)


def _decode_utf8(body: bytes, *, max_bytes: int) -> str:
    if not isinstance(body, bytes) or not body:
        raise _artifact_error("Artifact is empty or not binary data.")
    if len(body) > max_bytes:
        raise _artifact_error("Artifact exceeds the raw output limit.", 413)
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _artifact_error("Artifact is not valid UTF-8.") from error


def validate_markdown(body: bytes) -> bytes:
    """Validate a Markdown body without altering any valid bytes."""

    _decode_utf8(body, max_bytes=MAX_MARKDOWN_BYTES)
    return body


def assemble_markdown(prompt: bytes, brief: bytes) -> bytes:
    prompt = validate_markdown(prompt)
    brief = validate_markdown(brief)
    combined = prompt + MARKDOWN_SEPARATOR + brief
    if len(combined) > MAX_MARKDOWN_BYTES:
        raise _artifact_error("Combined Markdown exceeds the raw output limit.", 413)
    return combined


def _truncate_utf8(value: str, max_bytes: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value
    encoded = encoded[:max_bytes]
    while encoded:
        try:
            return encoded.decode("utf-8")
        except UnicodeDecodeError:
            encoded = encoded[:-1]
    return ""


def sanitize_mermaid(value: str | bytes) -> str:
    """Sanitize untrusted Mermaid into one bounded, flow-only response."""

    if isinstance(value, bytes):
        text = _decode_utf8(value, max_bytes=MAX_MARKDOWN_BYTES)
    elif isinstance(value, str):
        text = value
    else:
        raise _artifact_error("Mermaid artifact must be text.")

    text = _DIRECTIVE.sub("", text)
    if "%%{" in text:
        raise _artifact_error("Unterminated Mermaid directive.")
    text = _CONTROL_CHARACTERS.sub("", text)
    text = _COMMENT_LINE.sub("", text)
    text = text.replace("\r", "").strip()

    if not text:
        raise _artifact_error("Mermaid artifact is empty.")
    if _ACTIVE_TAG.search(text):
        raise _artifact_error("Mermaid artifact contains an active tag.")
    if _EVENT_HANDLER.search(text):
        raise _artifact_error("Mermaid artifact contains an event handler.")
    if _CLICK_DIRECTIVE.search(text):
        raise _artifact_error("Mermaid artifact contains a click directive.")
    if _EXTERNAL_REFERENCE.search(text):
        raise _artifact_error("Mermaid artifact contains an external reference.")
    if _NON_FLOWCHART_HEADER.search(text):
        raise _artifact_error("Only flowchart Mermaid artifacts are supported.")

    first_line = text.splitlines()[0]
    if _FLOWCHART_HEADER.fullmatch(first_line) is None:
        raise _artifact_error("Only flowchart Mermaid artifacts are supported.")

    return _truncate_utf8(text, MAX_MERMAID_BYTES)
