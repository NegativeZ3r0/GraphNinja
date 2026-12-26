"""Tests for Stage 5 GitHub PR review formatting and API publishing."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from graphninja.config import Severity
from graphninja.github.reporter import (
    REPORT_MARKER,
    GitHubPRReporter,
    render_finding_inline_comment,
    write_github_step_summary,
)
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


def _sample_diff_and_report() -> tuple[PRDiffContext, AnalysisReport]:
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
        functions_extracted=3,
        gnn_flagged_count=2,
        gnn_candidates_analyzed=2,
        agent_turns_used=3,
        findings=[_sample_finding(line=12), _sample_finding(line=99)],
    )
    return diff, report


def test_inline_comment_contains_github_suggestion_block() -> None:
    comment = render_finding_inline_comment(_sample_finding())
    assert "```suggestion" in comment
    assert "CWE-120" in comment
    assert "snprintf" in comment


def test_finding_rejects_inverted_line_range() -> None:
    with pytest.raises(ValidationError, match="end_line"):
        Finding(
            title="Invalid range",
            severity=Severity.HIGH,
            cwe_id="CWE-120",
            file_path="src/parser.cpp",
            start_line=20,
            end_line=15,
            explanation="Inverted lines should fail validation.",
        )


def test_github_reporter_publishes_inline_comments_for_diff_lines() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["payload"] = json.loads(request.content.decode())
        return httpx.Response(200, json={"id": 999, "state": "CHANGES_REQUESTED"})

    diff, report = _sample_diff_and_report()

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


def test_github_reporter_falls_back_to_updating_issue_comment_on_422() -> None:
    requests_seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append((request.method, request.url.path))
        if request.url.path.endswith("/pulls/42/reviews"):
            return httpx.Response(422, json={"message": "Unprocessable Entity"})
        if (
            request.method == "GET"
            and request.url.path == "/repos/acme/cpp-service/issues/42/comments"
        ):
            return httpx.Response(
                200,
                json=[{"id": 777, "body": f"{REPORT_MARKER}\nold report"}],
            )
        if (
            request.method == "PATCH"
            and request.url.path == "/repos/acme/cpp-service/issues/comments/777"
        ):
            return httpx.Response(200, json={"id": 777, "updated": True})
        raise AssertionError(f"Unexpected request: {request.method} {request.url.path}")

    diff, report = _sample_diff_and_report()

    with GitHubPRReporter(
        token="ghs_test",
        repository="acme/cpp-service",
        pr_number=42,
        transport=httpx.MockTransport(handler),
    ) as reporter:
        resp = reporter.publish(report, diff)

    assert resp == {"id": 777, "updated": True}
    assert requests_seen == [
        ("POST", "/repos/acme/cpp-service/pulls/42/reviews"),
        ("POST", "/repos/acme/cpp-service/pulls/42/reviews"),
        ("GET", "/repos/acme/cpp-service/issues/42/comments"),
        ("PATCH", "/repos/acme/cpp-service/issues/comments/777"),
    ]


def test_github_reporter_skips_gracefully_on_403_fork_pr() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403, json={"message": "Resource not accessible by integration"}
        )

    diff, report = _sample_diff_and_report()

    with GitHubPRReporter(
        token="ghs_readonly",
        repository="acme/cpp-service",
        pr_number=42,
        transport=httpx.MockTransport(handler),
    ) as reporter:
        resp = reporter.publish(report, diff)

    assert resp["skipped"] is True
    assert resp["status_code"] == 403


def test_write_github_step_summary_appends_markdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary_path = tmp_path / "step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))
    _, report = _sample_diff_and_report()

    write_github_step_summary(report)

    content = summary_path.read_text(encoding="utf-8")
    assert REPORT_MARKER in content
    assert "Buffer overflow in parse_packet" in content
