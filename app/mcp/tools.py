from __future__ import annotations

import asyncio
import copy
import json
import logging
import math
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.artifacts.base import ArtifactError, ArtifactStore
from app.config import Settings
from app.errors import AppError
from app.mcp.budget import canonical_json, enforce_budget
from app.models import (
    ArtifactKind,
    ArtifactPayload,
    McpTextContent,
    McpToolResult,
    RepoRef,
    ScanIntakeResult,
)
from app.urls import parse_github_url

logger = logging.getLogger("vibecheck.mcp")

MAX_ARGUMENT_ERROR_MESSAGE = "Tool arguments do not match the input schema."
MAX_INTERNAL_ERROR_MESSAGE = "MCP tool execution failed."

SCAN_TOOL_SCHEMA: dict[str, Any] = {
    "name": "vibecheck_web_scan",
    "description": (
        "Scan a public GitHub repository for security, quality, and readiness findings."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
            "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 25},
            "min_severity": {
                "type": ["string", "null"],
                "enum": [None, "fix_now", "fix_soon", "minor"],
                "default": None,
            },
            "summary_only": {"type": "boolean", "default": False},
        },
        "required": ["repo_url"],
        "additionalProperties": False,
    },
}

MAP_TOOL_SCHEMA: dict[str, Any] = {
    "name": "vibecheck_web_map",
    "description": "Return a bounded architecture graph for a public GitHub repository.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
            "detail": {
                "type": "string",
                "enum": ["clustered", "full"],
                "default": "clustered",
            },
            "max_nodes": {"type": "integer", "minimum": 1, "maximum": 200, "default": 60},
        },
        "required": ["repo_url"],
        "additionalProperties": False,
    },
}

BRIEF_TOOL_SCHEMA: dict[str, Any] = {
    "name": "vibecheck_web_brief",
    "description": "Return a deterministic engineering brief for a public GitHub repository.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
            "mode": {
                "type": "string",
                "enum": ["overview", "interview", "review"],
                "default": "overview",
            },
            "max_questions": {
                "type": "integer",
                "minimum": 1,
                "maximum": 30,
                "default": 10,
            },
        },
        "required": ["repo_url"],
        "additionalProperties": False,
    },
}

TRACE_TOOL_SCHEMA: dict[str, Any] = {
    "name": "vibecheck_web_trace_flow",
    "description": "Trace one graph node, file, route, or label in a public repository.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
            "target": {"type": "string", "minLength": 1, "maxLength": 512},
        },
        "required": ["repo_url", "target"],
        "additionalProperties": False,
    },
}

TOOL_SCHEMAS: tuple[dict[str, Any], ...] = (
    SCAN_TOOL_SCHEMA,
    MAP_TOOL_SCHEMA,
    BRIEF_TOOL_SCHEMA,
    TRACE_TOOL_SCHEMA,
)


class _ToolArguments(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ScanArguments(_ToolArguments):
    repo_url: str = Field(min_length=25, max_length=256)
    limit: int = Field(default=25, ge=1, le=200)
    min_severity: Literal["fix_now", "fix_soon", "minor"] | None = None
    summary_only: bool = False


class MapArguments(_ToolArguments):
    repo_url: str = Field(min_length=25, max_length=256)
    detail: Literal["clustered", "full"] = "clustered"
    max_nodes: int = Field(default=60, ge=1, le=200)


class BriefArguments(_ToolArguments):
    repo_url: str = Field(min_length=25, max_length=256)
    mode: Literal["overview", "interview", "review"] = "overview"
    max_questions: int = Field(default=10, ge=1, le=30)


class TraceArguments(_ToolArguments):
    repo_url: str = Field(min_length=25, max_length=256)
    target: str = Field(min_length=1, max_length=512)


_ARGUMENT_MODELS: dict[str, type[BaseModel]] = {
    "vibecheck_web_scan": ScanArguments,
    "vibecheck_web_map": MapArguments,
    "vibecheck_web_brief": BriefArguments,
    "vibecheck_web_trace_flow": TraceArguments,
}

_ARTIFACT_KINDS: dict[str, ArtifactKind] = {
    "vibecheck_web_scan": ArtifactKind.SCAN_JSON,
    "vibecheck_web_map": ArtifactKind.MAP_JSON,
    "vibecheck_web_brief": ArtifactKind.BRIEF_JSON,
    "vibecheck_web_trace_flow": ArtifactKind.MAP_JSON,
}

_SEVERITY_RANK = {"minor": 1, "fix_soon": 2, "fix_now": 3}


@dataclass(slots=True)
class McpContext:
    settings: Settings
    artifact_store: ArtifactStore | None = None
    preflight: Any = None
    scan_intake: Any = None
    rate_limiter: Any = None
    redis: Any = None
    ip_hash: str = "0" * 64
    wait_seconds: float | None = None
    sleep: Callable[[float], Awaitable[None]] | None = None
    clock: Callable[[], float] | None = None


def tool_result(payload: dict[str, Any], *, is_error: bool = False) -> McpToolResult:
    text = canonical_json(payload)
    return McpToolResult(
        content=[McpTextContent(text=text)],
        structured_content=payload,
        is_error=is_error,
    )


def error_tool_result(code: str, message: str) -> McpToolResult:
    return tool_result(
        {"error": {"code": code, "message": message}},
        is_error=True,
    )


def _repo_payload(repo: RepoRef) -> dict[str, str]:
    return {
        "owner": repo.owner,
        "repo": repo.name,
        "sha": repo.sha,
        "short_sha": repo.short_sha,
    }


def _result_url(repo: RepoRef) -> str:
    return f"/r/{repo.owner}/{repo.name}/{repo.short_sha}"


def _complete_envelope(
    repo: RepoRef,
    job_id: object,
    data: dict[str, Any],
    *,
    incomplete: bool = False,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "state": "complete",
        "repo": _repo_payload(repo),
        "job_id": str(job_id),
        "result_url": _result_url(repo),
        "data": data,
        "truncated": False,
        "incomplete": incomplete,
    }


def _in_progress_envelope(repo: RepoRef, intake_result: ScanIntakeResult) -> dict[str, Any]:
    job_id = str(intake_result.job.job_id)
    return {
        "schema_version": "1.0",
        "state": "in_progress",
        "repo": _repo_payload(repo),
        "job_id": job_id,
        "result_url": _result_url(repo),
        "events_url": f"/api/jobs/{job_id}/events",
        "data": {},
        "truncated": False,
        "incomplete": True,
    }


async def _get_artifact(
    context: McpContext,
    repo: RepoRef,
    kind: ArtifactKind,
) -> ArtifactPayload | None:
    store = context.artifact_store
    if store is None:
        return None
    return await store.get_artifact(repo.owner, repo.name, repo.sha, kind)


async def _wait_for_artifact(
    context: McpContext,
    repo: RepoRef,
    kind: ArtifactKind,
) -> ArtifactPayload | None:
    configured = context.wait_seconds
    wait_seconds = (
        float(configured) if configured is not None else float(context.settings.mcp_wait_seconds)
    )
    wait_seconds = max(0.0, wait_seconds)
    attempts = max(1, math.ceil(wait_seconds / 0.25))
    sleep = context.sleep or asyncio.sleep
    deadline = time.monotonic() + wait_seconds

    for attempt in range(attempts):
        artifact = await _get_artifact(context, repo, kind)
        if artifact is not None:
            return artifact
        if attempt + 1 >= attempts:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        await sleep(min(0.25, remaining))
    return None


def _reject_json_constant(_value: str) -> None:
    raise ValueError("invalid JSON constant")


def _parse_json_object(body: bytes) -> dict[str, Any]:
    try:
        text = body.decode("utf-8")
        value = json.loads(text, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError) as error:
        raise ArtifactError(
            "Stored scan JSON is invalid.",
            code="INVALID_ARTIFACT",
            status_code=400,
        ) from error
    if not isinstance(value, dict):
        raise ArtifactError(
            "Stored scan JSON is invalid.",
            code="INVALID_ARTIFACT",
            status_code=400,
        )
    return value


def _project_scan(report: dict[str, Any], arguments: ScanArguments) -> dict[str, Any]:
    data = copy.deepcopy(report)
    raw_findings = data.get("findings")
    findings = raw_findings if isinstance(raw_findings, list) else []
    total = len(findings)

    threshold = _SEVERITY_RANK.get(arguments.min_severity or "", 0)
    matching: list[Any] = []
    for finding in findings:
        severity = finding.get("severity") if isinstance(finding, dict) else None
        if threshold == 0 or _SEVERITY_RANK.get(str(severity), 0) >= threshold:
            matching.append(finding)

    if arguments.summary_only:
        data.pop("findings", None)
        returned = 0
        has_more = False
    else:
        selected = matching[: arguments.limit]
        data["findings"] = copy.deepcopy(selected)
        returned = len(selected)
        has_more = len(selected) < len(matching)

    data["pagination"] = {
        "total": total,
        "matching": len(matching),
        "returned": returned,
        "limit": arguments.limit,
        "min_severity": arguments.min_severity,
        "summary_only": arguments.summary_only,
        "has_more": has_more,
    }
    return data


def _project_map(report: dict[str, Any], arguments: MapArguments) -> dict[str, Any]:
    data = copy.deepcopy(report)
    nodes = data.get("nodes")
    nodes = nodes if isinstance(nodes, list) else []
    selected = nodes[: arguments.max_nodes]
    data["nodes"] = copy.deepcopy(selected)
    data["pagination"] = {
        "total_nodes": len(nodes),
        "returned_nodes": len(selected),
        "max_nodes": arguments.max_nodes,
        "detail": arguments.detail,
        "has_more": len(selected) < len(nodes),
    }
    return data


def _project_brief(report: dict[str, Any], arguments: BriefArguments) -> dict[str, Any]:
    data = copy.deepcopy(report)
    data["mode"] = arguments.mode
    questions = data.get("questions")
    questions = questions if isinstance(questions, list) else []
    data["questions"] = copy.deepcopy(questions[: arguments.max_questions])
    return data


def _normalize_path(value: object) -> str:
    if not isinstance(value, str):
        return ""
    normalized = value.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def _dict_items(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _trace_selection(
    report: dict[str, Any],
    target: str,
) -> tuple[str, dict[str, Any] | None, list[dict[str, Any]]]:
    nodes = _dict_items(report.get("nodes"))
    flows = _dict_items(report.get("flows"))

    for node in nodes:
        if node.get("id") == target:
            return "node", node, flows

    normalized_target = _normalize_path(target)
    if normalized_target:
        for node in nodes:
            if _normalize_path(node.get("file")) == normalized_target:
                return "file", node, flows

    matched_flows = [flow for flow in flows if flow.get("path") == target]
    if matched_flows:
        entry_id = matched_flows[0].get("entry")
        selected_node = next(
            (node for node in nodes if node.get("id") == entry_id),
            None,
        )
        return "route", selected_node, matched_flows

    needle = target.casefold()
    for node in nodes:
        haystacks = (
            str(node.get("id", "")),
            str(node.get("label", "")),
            str(node.get("file", "")),
        )
        if any(needle in value.casefold() for value in haystacks):
            return "substring", node, flows

    return "not_found", None, []


def _project_trace(report: dict[str, Any], arguments: TraceArguments) -> dict[str, Any]:
    match_kind, node, candidate_flows = _trace_selection(report, arguments.target)
    nodes = _dict_items(report.get("nodes"))
    edges = _dict_items(report.get("edges"))
    findings = _dict_items(report.get("findings"))

    node_id = node.get("id") if node is not None else None
    node_id_text = str(node_id) if node_id is not None else None
    selected_edges: list[dict[str, Any]] = []
    upstream_ids: list[str] = []
    downstream_ids: list[str] = []

    if node_id_text is not None:
        for edge in edges:
            source = edge.get("source")
            target = edge.get("target")
            source_id = str(source) if source is not None else None
            target_id = str(target) if target is not None else None
            if source_id == node_id_text or target_id == node_id_text:
                selected_edges.append(edge)
            if target_id == node_id_text and source_id is not None:
                upstream_ids.append(source_id)
            if source_id == node_id_text and target_id is not None:
                downstream_ids.append(target_id)

    nodes_by_id = {str(item.get("id")): item for item in nodes if item.get("id") is not None}
    upstream = [
        nodes_by_id[node_key] for node_key in dict.fromkeys(upstream_ids) if node_key in nodes_by_id
    ]
    downstream = [
        nodes_by_id[node_key]
        for node_key in dict.fromkeys(downstream_ids)
        if node_key in nodes_by_id
    ]

    if match_kind == "route":
        matched_flows = candidate_flows
    else:
        matched_flows = []
        for flow in candidate_flows:
            raw_steps = flow.get("steps")
            steps = raw_steps if isinstance(raw_steps, list) else []
            members = {
                str(member)
                for member in [flow.get("entry"), flow.get("exit"), *steps]
                if member is not None
            }
            if node_id_text is not None and node_id_text in members:
                matched_flows.append(flow)

    related_finding_ids: set[str] = set()
    if node is not None:
        finding_ids = node.get("finding_ids")
        if isinstance(finding_ids, list):
            related_finding_ids.update(str(value) for value in finding_ids)
    for flow in matched_flows:
        finding_ids = flow.get("finding_ids")
        if isinstance(finding_ids, list):
            related_finding_ids.update(str(value) for value in finding_ids)

    normalized_target = _normalize_path(arguments.target)
    selected_file = _normalize_path(node.get("file")) if node is not None else ""
    related_findings = []
    for finding in findings:
        finding_id = str(finding.get("id", ""))
        finding_file = _normalize_path(finding.get("file"))
        if (
            finding_id in related_finding_ids
            or (selected_file and finding_file == selected_file)
            or (normalized_target and finding_file == normalized_target)
        ):
            related_findings.append(finding)

    return {
        "target": arguments.target,
        "match": {"kind": match_kind, "node_id": node_id_text},
        "node": copy.deepcopy(node),
        "upstream": copy.deepcopy(upstream),
        "downstream": copy.deepcopy(downstream),
        "edges": copy.deepcopy(selected_edges),
        "flows": copy.deepcopy(matched_flows),
        "findings": copy.deepcopy(related_findings),
    }


def _project(
    tool_name: str,
    report: dict[str, Any],
    arguments: BaseModel,
) -> dict[str, Any]:
    if tool_name == "vibecheck_web_scan":
        return _project_scan(report, arguments)  # type: ignore[arg-type]
    if tool_name == "vibecheck_web_map":
        return _project_map(report, arguments)  # type: ignore[arg-type]
    if tool_name == "vibecheck_web_brief":
        return _project_brief(report, arguments)  # type: ignore[arg-type]
    return _project_trace(report, arguments)  # type: ignore[arg-type]


async def _execute_validated(
    tool_name: str,
    arguments: BaseModel,
    context: McpContext,
) -> dict[str, Any]:
    parsed_repo = parse_github_url(getattr(arguments, "repo_url"))
    if context.preflight is None:
        raise AppError(
            "SERVICE_UNAVAILABLE",
            "Repository preflight is unavailable.",
            503,
        )
    repo = await context.preflight.resolve(parsed_repo.owner, parsed_repo.name)
    kind = _ARTIFACT_KINDS[tool_name]

    artifact = await _get_artifact(context, repo, kind)
    intake_result: ScanIntakeResult | None = None
    if artifact is None:
        if context.scan_intake is None:
            raise AppError("SERVICE_UNAVAILABLE", "Scan intake is unavailable.", 503)
        intake_result = await context.scan_intake.prepare(
            repo,
            context.ip_hash or ("0" * 64),
        )
        artifact = await _wait_for_artifact(context, repo, kind)

    if artifact is None:
        if intake_result is None:
            raise AppError("SCAN_NOT_FOUND", "No completed scan is available.", 404)
        return _in_progress_envelope(repo, intake_result)

    report = _parse_json_object(artifact.body)
    data = _project(tool_name, report, arguments)
    return _complete_envelope(
        repo,
        artifact.job_id,
        data,
        incomplete=bool(report.get("incomplete", False)),
    )


async def execute_tool(
    name: str,
    arguments: object,
    context: McpContext,
) -> McpToolResult:
    model = _ARGUMENT_MODELS.get(name)
    if model is None:
        return error_tool_result("UNKNOWN_TOOL", "Unknown MCP tool.")

    try:
        validated = model.model_validate(arguments)
    except ValidationError:
        return error_tool_result("INVALID_ARGUMENTS", MAX_ARGUMENT_ERROR_MESSAGE)

    try:
        payload = await _execute_validated(name, validated, context)
        if payload.get("state") == "complete":
            payload = enforce_budget(payload, name)
        return tool_result(payload)
    except AppError as error:
        return error_tool_result(error.code, error.message)
    except Exception as error:
        logger.error(
            "MCP tool execution failed",
            extra={"tool": name, "error_type": type(error).__name__},
        )
        return error_tool_result("INTERNAL_ERROR", MAX_INTERNAL_ERROR_MESSAGE)
