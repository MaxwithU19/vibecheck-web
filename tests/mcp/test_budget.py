from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from app.mcp.budget import MAX_RESPONSE_CHARACTERS, enforce_budget

REPO = {
    "owner": "octocat",
    "repo": "Hello-World",
    "sha": "a" * 40,
    "short_sha": "a" * 7,
}


def envelope(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "state": "complete",
        "repo": REPO,
        "job_id": "00000000-0000-4000-8000-000000000123",
        "result_url": "/r/octocat/Hello-World/aaaaaaa",
        "data": data,
        "truncated": False,
        "incomplete": False,
    }


def length(payload: dict[str, Any]) -> int:
    return len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


def test_small_payload_is_unchanged() -> None:
    payload = envelope({"findings": [{"id": "small"}]})

    result = enforce_budget(payload, "vibecheck_web_scan")

    assert result == payload
    assert result["truncated"] is False
    assert result["incomplete"] is False


def test_scan_trims_trailing_findings_before_source_excerpts() -> None:
    findings = [
        {"id": f"f{index}", "severity": "fix_now", "snippet": "x" * 5_000} for index in range(20)
    ]
    payload = envelope({"findings": findings, "warnings": ["keep"]})

    result = enforce_budget(payload, "vibecheck_web_scan")

    assert length(result) <= MAX_RESPONSE_CHARACTERS
    assert result["truncated"] is True
    assert result["incomplete"] is True
    assert len(result["data"]["findings"]) < len(findings)
    assert all("snippet" in finding for finding in result["data"]["findings"])


def test_map_removes_findings_before_flows_edges_and_nodes() -> None:
    data = {
        "findings": [{"id": f"f{i}", "title": "x" * 2_000} for i in range(30)],
        "flows": [{"id": "flow-1", "title": "keep"}],
        "edges": [{"id": "e1", "source": "a", "target": "b"}],
        "clusters": [{"id": "c1", "label": "keep"}],
        "nodes": [{"id": "a", "label": "keep"}, {"id": "b", "label": "keep"}],
    }
    payload = envelope(data)

    result = enforce_budget(payload, "vibecheck_web_map")

    assert length(result) <= MAX_RESPONSE_CHARACTERS
    assert result["data"]["findings"] == []
    assert result["data"]["flows"] == [{"id": "flow-1", "title": "keep"}]
    assert result["data"]["edges"] == [{"id": "e1", "source": "a", "target": "b"}]
    assert len(result["data"]["nodes"]) == 2


def test_brief_trims_questions_before_reading_tour() -> None:
    questions = [{"id": f"q{i}", "question": "x" * 2_000} for i in range(30)]
    data = {
        "mode": "overview",
        "questions": questions,
        "reading_tour": [{"step": 1, "file": "app.py"}],
        "flows": [{"id": "flow-1"}],
        "mermaid": "flowchart TD\nA-->B",
        "warnings": ["keep"],
    }

    result = enforce_budget(envelope(data), "vibecheck_web_brief")

    assert length(result) <= MAX_RESPONSE_CHARACTERS
    assert len(result["data"]["questions"]) < len(questions)
    assert result["data"]["reading_tour"] == [{"step": 1, "file": "app.py"}]


def test_trace_trims_findings_before_neighbors() -> None:
    data = {
        "target": "node-a",
        "match": {"kind": "node", "node_id": "node-a"},
        "node": {"id": "node-a"},
        "findings": [{"id": f"f{i}", "detail": "x" * 2_000} for i in range(30)],
        "flows": [{"id": "flow-1"}],
        "edges": [{"id": "e1"}],
        "downstream": [{"id": "node-b"}],
        "upstream": [{"id": "node-z"}],
    }

    result = enforce_budget(envelope(data), "vibecheck_web_trace_flow")

    assert length(result) <= MAX_RESPONSE_CHARACTERS
    assert result["data"]["findings"] == []
    assert result["data"]["downstream"] == [{"id": "node-b"}]
    assert result["data"]["upstream"] == [{"id": "node-z"}]


@pytest.mark.parametrize(
    "tool",
    [
        "vibecheck_web_scan",
        "vibecheck_web_map",
        "vibecheck_web_brief",
        "vibecheck_web_trace_flow",
    ],
)
def test_extreme_payload_always_fits_in_budget(tool: str) -> None:
    data = {
        "findings": [{"id": "f", "snippet": "界" * 20_000}],
        "questions": [{"id": "q", "question": "界" * 20_000}],
        "reading_tour": [{"file": "x" * 20_000}],
        "flows": [{"id": "flow", "steps": ["x" * 20_000]}],
        "edges": [{"id": "e", "label": "x" * 20_000}],
        "clusters": [{"id": "c", "label": "x" * 20_000}],
        "nodes": [{"id": "n", "label": "x" * 20_000}],
        "downstream": [{"id": "d", "label": "x" * 20_000}],
        "upstream": [{"id": "u", "label": "x" * 20_000}],
        "mermaid": "flowchart TD\n" + "A-->" * 10_000,
        "warnings": ["warning " * 5_000],
        "overview": "overview " * 5_000,
    }
    payload = envelope(data)

    result = enforce_budget(payload, tool)

    assert length(result) <= MAX_RESPONSE_CHARACTERS
    assert result["truncated"] is True
    assert result["incomplete"] is True


def test_budget_enforcement_is_deterministic_and_does_not_mutate_input() -> None:
    payload = envelope({"findings": [{"id": str(i), "snippet": "x" * 1_000} for i in range(40)]})
    original = copy.deepcopy(payload)

    first = enforce_budget(payload, "vibecheck_web_scan")
    second = enforce_budget(payload, "vibecheck_web_scan")

    assert payload == original
    assert first == second
    assert length(first) <= MAX_RESPONSE_CHARACTERS
