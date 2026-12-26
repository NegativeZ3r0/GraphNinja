"""Stage 5: GitHub PR Review publisher with inline code suggestions and FastVulnGNN summary."""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

import httpx

from graphninja.config import GraphNinjaSettings, Severity
from graphninja.models import AnalysisReport, Finding, PRDiffContext

REPORT_MARKER = "<!-- graphninja-sast-report -->"

_SEVERITY_BADGE: dict[Severity, str] = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MEDIUM",
    Severity.LOW: "LOW",
    Severity.NONE: "NONE",
}


def render_finding_inline_comment(finding: Finding) -> str:
    """Format a single GitHub PR inline review comment with an optional ```suggestion block."""
    parts = [
        f"### [{_SEVERITY_BADGE[finding.severity]}] {finding.title} (`{finding.cwe_id}`)",
        "",
        f"**Confidence:** `{finding.confidence}`"
        + (
            f" | **Function:** `{finding.vulnerable_function}`"
            if finding.vulnerable_function
            else ""
        ),
        "",
        finding.explanation,
    ]
    if finding.dataflow_summary:
        parts.extend(["", f"**Dataflow:** `{finding.dataflow_summary}`"])
    if finding.remediation_notes:
        parts.extend(["", f"**Remediation:** {finding.remediation_notes}"])
    if finding.suggested_patch.strip():
        parts.extend(["", "```suggestion", finding.suggested_patch.rstrip("\n"), "```"])
    return "\n".join(parts)


def render_summary_markdown(report: AnalysisReport) -> str:
    """Render the top-level Markdown summary posted to the PR review / issue comment."""
    counts = Counter(f.severity for f in report.findings)
    lines = [
        REPORT_MARKER,
        "## GraphNinja Agentic SAST Report (v0.2.0 Experimental — FastVulnGNN)",
        "",
        report.executive_summary
        or "Automated Joern v2.0.x intra-procedural CPG + FastVulnGNN + Gemini security analysis complete.",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Pipeline Mode | `{report.pipeline_mode}` |",
        f"| Model | `{report.model}` |",
        f"| C/C++ Files Staged (CPG) | {report.cpp_files_indexed} |",
        f"| PR Changed C/C++ Files | {report.changed_cpp_files} |",
        f"| Intra-Procedural Functions Extracted | {report.functions_extracted} |",
        f"| FastVulnGNN Flagged / Forwarded (threshold `{report.gnn_threshold:.2f}`) | "
        f"{report.gnn_flagged_count} / {report.gnn_candidates_analyzed} |",
        f"| Agent Turns / Joern Tool Calls | {report.agent_turns_used} / {len(report.tool_calls)} |",
        *(
            [
                f"| Token Usage (Input / Output) | {report.prompt_tokens:,} / {report.output_tokens:,} |"
            ]
            if (report.prompt_tokens or report.output_tokens)
            else []
        ),
        f"| Findings (Critical / High / Medium / Low) | "
        f"{counts[Severity.CRITICAL]} / {counts[Severity.HIGH]} / "
        f"{counts[Severity.MEDIUM]} / {counts[Severity.LOW]} |",
        "",
    ]

    if report.gnn_scores:
        lines.extend(
            [
                "<details><summary>FastVulnGNN Intra-Procedural Ranking "
                f"({len(report.gnn_scores)} function(s) scored)</summary>",
                "",
                "| Function | Location | Vuln Prob | Nodes / Edges | Status |",
                "| :--- | :--- | :---: | :---: | :---: |",
            ]
        )
        for score in report.gnn_scores[:25]:
            status = "FLAGGED" if score.flagged else "filtered"
            lines.append(
                f"| `{score.function_name}` | `{score.file_path}:{score.start_line}` | "
                f"`{score.vuln_prob:.4f}` | {score.num_nodes} / {score.num_edges} | {status} |"
            )
        lines.extend(["", "</details>", ""])

    if not report.findings:
        lines.append(
            "No confirmed vulnerabilities were identified in this pull request."
        )
        return "\n".join(lines)

    lines.extend(
        [
            "### Confirmed Findings",
            "",
            "| Severity | CWE | Location | Title |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for finding in report.findings:
        loc = f"`{finding.file_path}:{finding.start_line}`"
        lines.append(
            f"| **{_SEVERITY_BADGE[finding.severity]}** | `{finding.cwe_id}` | {loc} | {finding.title} |"
        )

    lines.append("")
    for idx, finding in enumerate(report.findings, start=1):
        lines.append(
            f"<details><summary>{idx}. [{_SEVERITY_BADGE[finding.severity]}] {finding.title}</summary>"
        )
        lines.append("")
        lines.append(render_finding_inline_comment(finding))
        lines.append("")
        lines.append("</details>")
        lines.append("")

    return "\n".join(lines)


def write_github_step_summary(report: AnalysisReport) -> None:
    """Append the Markdown report to $GITHUB_STEP_SUMMARY when running in GitHub Actions."""
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_file:
        return
    with Path(summary_file).open("a", encoding="utf-8") as fh:
        fh.write(render_summary_markdown(report))
        fh.write("\n")


def resolve_pr_context_from_env(
    settings: GraphNinjaSettings,
) -> tuple[str, int | None, str]:
    """Resolve (owner/repo, pr_number, base_sha) from settings or GitHub Actions event payload."""
    repo = settings.github_repository or os.environ.get("GITHUB_REPOSITORY", "")
    pr_number = settings.pr_number
    base_sha = settings.base_sha

    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if event_path and Path(event_path).is_file():
        payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
        pr = payload.get("pull_request") or {}
        if pr_number is None and pr.get("number"):
            pr_number = int(pr["number"])
        if not base_sha and pr.get("base", {}).get("sha"):
            base_sha = str(pr["base"]["sha"])

    return repo, pr_number, base_sha


class GitHubPRReporter:
    """Publishes GraphNinja findings as GitHub PR reviews with inline code suggestions."""

    def __init__(
        self,
        token: str,
        repository: str,
        pr_number: int,
        api_url: str = "https://api.github.com",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._repository = repository
        self._pr_number = pr_number
        self._client = httpx.Client(
            base_url=api_url.rstrip("/"),
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            timeout=30.0,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GitHubPRReporter:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def build_review_payload(
        self,
        report: AnalysisReport,
        diff: PRDiffContext,
    ) -> dict[str, Any]:
        """Split findings into diff-anchored inline comments and top-level review body."""
        inline_comments: list[dict[str, Any]] = []
        for finding in report.findings:
            if not diff.is_line_in_diff(finding.file_path, finding.end_line):
                continue
            comment: dict[str, Any] = {
                "path": finding.file_path.lstrip("./"),
                "line": finding.end_line,
                "side": "RIGHT",
                "body": render_finding_inline_comment(finding),
            }
            if finding.start_line < finding.end_line and diff.is_line_in_diff(
                finding.file_path, finding.start_line
            ):
                comment["start_line"] = finding.start_line
                comment["start_side"] = "RIGHT"
            inline_comments.append(comment)

        event = (
            "REQUEST_CHANGES"
            if report.highest_severity.rank >= Severity.HIGH.rank
            else "COMMENT"
        )
        return {
            "event": event,
            "body": render_summary_markdown(report),
            "comments": inline_comments,
        }

    def upsert_summary_comment(self, report: AnalysisReport) -> dict[str, Any]:
        """Create or update a single GraphNinja issue comment identified by REPORT_MARKER."""
        comments_url = f"/repos/{self._repository}/issues/{self._pr_number}/comments"
        body = render_summary_markdown(report)

        list_resp = self._client.get(comments_url, params={"per_page": 100})
        if list_resp.status_code == 403:
            return {
                "skipped": True,
                "status_code": 403,
                "reason": "GitHub token lacks permission to comment on this PR (e.g. fork PR).",
            }

        existing_comment_id: int | None = None
        if list_resp.status_code == 200:
            items = list_resp.json()
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and REPORT_MARKER in str(
                        item.get("body", "")
                    ):
                        raw_id = item.get("id")
                        if isinstance(raw_id, int):
                            existing_comment_id = raw_id
                            break

        if existing_comment_id is not None:
            resp = self._client.patch(
                f"/repos/{self._repository}/issues/comments/{existing_comment_id}",
                json={"body": body},
            )
        else:
            resp = self._client.post(comments_url, json={"body": body})

        if resp.status_code == 403:
            return {
                "skipped": True,
                "status_code": 403,
                "reason": "GitHub token lacks permission to comment on this PR (e.g. fork PR).",
            }

        resp.raise_for_status()
        return dict(resp.json())

    def publish(self, report: AnalysisReport, diff: PRDiffContext) -> dict[str, Any]:
        """Post a PR review (with inline suggestions), degrading cleanly on 422 or 403."""
        payload = self.build_review_payload(report, diff)
        review_url = f"/repos/{self._repository}/pulls/{self._pr_number}/reviews"
        resp = self._client.post(review_url, json=payload)

        if resp.status_code == 403:
            return {
                "skipped": True,
                "status_code": 403,
                "reason": "GitHub token lacks permission to publish PR reviews (e.g. fork PR).",
            }

        if resp.status_code == 422 and payload["comments"]:
            payload["comments"] = []
            resp = self._client.post(review_url, json=payload)

        if resp.status_code == 422:
            return self.upsert_summary_comment(report)

        if resp.status_code == 403:
            return {
                "skipped": True,
                "status_code": 403,
                "reason": "GitHub token lacks permission to publish PR reviews (e.g. fork PR).",
            }

        resp.raise_for_status()
        return dict(resp.json())
