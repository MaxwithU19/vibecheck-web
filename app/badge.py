from __future__ import annotations

from enum import StrEnum
from xml.sax.saxutils import escape

from app.models import ReadinessVerdict, RepoSummary

BADGE_HEIGHT = 20
BADGE_HORIZONTAL_PADDING = 12
BADGE_CHARACTER_WIDTH = 6
BADGE_LEFT_LABEL = "vibecheck"
BADGE_LEFT_FILL = "#57606a"
BADGE_TEXT_FILL = "#ffffff"
_XML_ENTITIES = {'"': "&quot;", "'": "&apos;"}


class BadgeStyle(StrEnum):
    FLAT = "flat"
    FLAT_SQUARE = "flat-square"


_VERDICT_DISPLAY: dict[ReadinessVerdict, tuple[str, str]] = {
    ReadinessVerdict.READY: ("ready", "#1a7f37"),
    ReadinessVerdict.FIX_BEFORE_LAUNCH: ("fix soon", "#8a5a00"),
    ReadinessVerdict.DO_NOT_DEPLOY: ("blocked", "#b42318"),
    ReadinessVerdict.UNKNOWN: ("no scan", "#57606a"),
}


def _escape(value: object) -> str:
    return escape(str(value), _XML_ENTITIES)


def _segment_width(label: str) -> int:
    return BADGE_CHARACTER_WIDTH * len(label) + BADGE_HORIZONTAL_PADDING


def render_badge(
    summary: RepoSummary | None,
    style: BadgeStyle | str = BadgeStyle.FLAT_SQUARE,
) -> bytes:
    try:
        selected_style = BadgeStyle(style)
    except ValueError as error:
        raise ValueError("badge style must be flat or flat-square") from error

    verdict = summary.verdict if summary is not None else ReadinessVerdict.UNKNOWN
    status_text, status_fill = _VERDICT_DISPLAY[verdict]
    title = (
        f"vibecheck: {summary.readiness_label}"
        if summary is not None
        else "vibecheck: no scan"
    )

    left_width = _segment_width(BADGE_LEFT_LABEL)
    right_width = _segment_width(status_text)
    total_width = left_width + right_width
    radius = 0 if selected_style is BadgeStyle.FLAT_SQUARE else 3
    left_text_x = left_width // 2
    right_text_x = left_width + right_width // 2
    escaped_title = _escape(title)
    escaped_status = _escape(status_text)

    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="{BADGE_HEIGHT}" '
        f'role="img" aria-label="{escaped_title}">'
        f"<title>{escaped_title}</title>"
        f'<rect width="{left_width}" height="{BADGE_HEIGHT}" rx="{radius}" '
        f'fill="{BADGE_LEFT_FILL}"/>'
        f'<rect x="{left_width}" width="{right_width}" height="{BADGE_HEIGHT}" rx="{radius}" '
        f'fill="{status_fill}"/>'
        f'<g fill="{BADGE_TEXT_FILL}" text-anchor="middle" font-size="11">'
        f'<text x="{left_text_x}" y="14">{_escape(BADGE_LEFT_LABEL)}</text>'
        f'<text x="{right_text_x}" y="14">{escaped_status}</text>'
        f"</g></svg>"
    )
    return svg.encode("utf-8")
