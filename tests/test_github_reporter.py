"""Tests for Stage 5 GitHub PR review formatting and API publishing."""

from __future__ import annotations

import json

import httpx

from graphninja.config import Severity
from graphninja.github.reporter import GitHubPRReporter, render_finding_inline_comment
from graphninja.models import (
    AnalysisReport,
    ChangedFile,
    DiffHunk,
    Finding,
    PRDiffContext,
)


def _sample_finding(line: int = 12) -> Finding:
    return Finding(
        title="Buffer overflow in parse_packet",
        severity=Severity.CRITICAL,
        cwe_id="CWE-120",
        confidence="high",
        file_path="src/parser.cpp",
        start_line=line,
        end_line=line,
        vulnerable_function="parse_packet",
        explanation="Unbounded strcpy into 64-byte buffer.",
        suggested_patch='    std::snprintf(out->payload, sizeof(out->payload), "%s", raw_input);',
    )


def test_inline_comment_contains_github_suggestion_block() -> None:
    comment = render_finding_inline_comment(_sample_finding())
    assert "```suggestion" in comment
    assert "CWE-120" in comment
    assert "snprintf" in comment


def test_github_reporter_publishes_inline_comments_for_diff_lines() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["payload"] = json.loads(request.content.decode())
        return httpx.Response(200, json={"id": 999, "state": "CHANGES_REQUESTED"})

    diff = PRDiffContext(
        base_sha="aaa",
        head_sha="bbb",
        changed_files=[
            ChangedFile(
                path="src/parser.cpp",
                hunks=[DiffHunk(old_start=10, old_count=3, new_start=10, new_count=5)],
            )
        ],
    )
    report = AnalysisReport(
        base_sha="aaa",
        head_sha="bbb",
        model="gemini-4-hydrogen",
        cpp_files_indexed=3,
        changed_cpp_files=1,
        taint_slices_found=2,
        taint_slices_analyzed=2,
        agent_turns_used=3,
        findings=[_sample_finding(line=12), _sample_finding(line=99)],
    )

    with GitHubPRReporter(
        token="ghs_test",
        repository="acme/cpp-service",
        pr_number=42,
        transport=httpx.MockTransport(handler),
    ) as reporter:
        resp = reporter.publish(report, diff)

    assert resp["id"] == 999
    assert captured["path"] == "/repos/acme/cpp-service/pulls/42/reviews"
    payload = captured["payload"]
    assert isinstance(payload, dict)
    assert payload["event"] == "REQUEST_CHANGES"
    # Line 12 is in diff; line 99 is outside diff and only appears in the summary body
    assert len(payload["comments"]) == 1
    assert payload["comments"][0]["line"] == 12
