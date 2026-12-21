"""End-to-end GraphNinja 5-stage Agentic SAST pipeline orchestrator."""

from __future__ import annotations

import os
from pathlib import Path

from rich.console import Console

from graphninja.config import GraphNinjaSettings
from graphninja.context.engineer import build_llm_context
from graphninja.git.diff_parser import compute_git_diff
from graphninja.github.reporter import (
    GitHubPRReporter,
    render_summary_markdown,
    resolve_pr_context_from_env,
    write_github_step_summary,
)
from graphninja.joern.session import JoernSession
from graphninja.llm.agent import GeminiSecurityAgent
from graphninja.llm.tools import JoernToolRegistry
from graphninja.models import AnalysisReport
from graphninja.stages.cpg_builder import build_feature_branch_cpg, resolve_joern_binary
from graphninja.stages.taint_slicer import extract_pr_taint_slices

console = Console()


def write_report_artifacts(report: AnalysisReport, work_dir: Path) -> tuple[Path, Path]:
    """Persist JSON and Markdown reports inside the workspace work directory."""
    work_dir.mkdir(parents=True, exist_ok=True)
    json_path = work_dir / "graphninja-report.json"
    md_path = work_dir / "graphninja-report.md"
    json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    md_path.write_text(render_summary_markdown(report), encoding="utf-8")
    return json_path, md_path


def write_github_outputs(
    report: AnalysisReport, json_path: Path, md_path: Path
) -> None:
    """Export GitHub Action step outputs if $GITHUB_OUTPUT is set."""
    output_file = os.environ.get("GITHUB_OUTPUT")
    if not output_file:
        return
    with Path(output_file).open("a", encoding="utf-8") as fh:
        fh.write(f"findings-count={len(report.findings)}\n")
        fh.write(f"highest-severity={report.highest_severity.value}\n")
        fh.write(f"report-json={json_path}\n")
        fh.write(f"report-markdown={md_path}\n")


def run_pipeline(settings: GraphNinjaSettings) -> AnalysisReport:
    """Execute all five GraphNinja stages sequentially on the checked-out feature branch."""
    repository, pr_number, resolved_base = resolve_pr_context_from_env(settings)

    console.rule("[bold purple]GraphNinja — Agentic C/C++ SAST Pipeline[/bold purple]")
    console.print(f"[cyan]Repo:[/cyan] {settings.repo_path.resolve()}")

    # Parse PR diff first so we can skip CPG work when no C/C++ files changed
    diff = compute_git_diff(
        repo_path=settings.repo_path,
        base_sha=resolved_base,
        head_sha=settings.head_sha,
        extensions=settings.target_extensions,
    )
    if not diff.changed_files:
        console.print(
            "[yellow]No C/C++ files changed in this PR. Skipping analysis.[/yellow]"
        )
        report = AnalysisReport(
            base_sha=diff.base_sha,
            head_sha=diff.head_sha,
            model=settings.gemini_model,
            cpp_files_indexed=0,
            changed_cpp_files=0,
            taint_slices_found=0,
            taint_slices_analyzed=0,
            agent_turns_used=0,
            executive_summary="No C/C++ source or header files were modified in this pull request.",
        )
        json_path, md_path = write_report_artifacts(report, settings.resolved_work_dir)
        write_github_outputs(report, json_path, md_path)
        write_github_step_summary(report)
        return report

    # Stage 1: Full codebase CPG generation of the feature branch
    console.print(
        "[bold]Stage 1/5:[/bold] Building full-codebase Joern CPG for feature branch..."
    )

    settings = settings.model_copy(
        update={
            "joern_parse_bin": resolve_joern_binary(settings.joern_parse_bin),
            "joern_bin": resolve_joern_binary(settings.joern_bin),
        }
    )

    cpg_result = build_feature_branch_cpg(settings)
    console.print(
        f"  Built `{cpg_result.cpg_path.name}` across {cpg_result.cpp_file_count} C/C++ files "
        f"in {cpg_result.build_seconds}s."
    )

    # Keep the compiled CPG hot in a persistent Joern server across Stage 2 and Stage 4
    with JoernSession(settings=settings, cpg_path=cpg_result.cpg_path) as joern_session:
        # Stage 2: Inter-procedural taint slicing around PR changes
        console.print(
            "[bold]Stage 2/5:[/bold] Running PR-scoped inter-procedural taint slicing..."
        )
        slices = extract_pr_taint_slices(
            session=joern_session,
            diff=diff,
            repo_path=settings.repo_path,
            max_flows=max(settings.max_slices * 2, 50),
        )
        console.print(f"  Extracted {len(slices)} candidate taint slice(s).")

        # Stage 3: Context engineering for Gemini
        console.print(
            "[bold]Stage 3/5:[/bold] Engineering ranked, token-budgeted LLM context..."
        )
        engineered = build_llm_context(
            diff=diff,
            slices=slices,
            max_slices=settings.max_slices,
            max_context_chars=settings.max_context_chars,
        )

        # Stage 4: Agentic review with Joern-powered tool calls
        console.print(
            f"[bold]Stage 4/5:[/bold] Running Gemini ({settings.gemini_model}) with Joern CPG tools..."
        )
        registry = JoernToolRegistry(
            session=joern_session, repo_path=settings.repo_path
        )
        agent = GeminiSecurityAgent(settings=settings, tool_registry=registry)
        agent_result = agent.analyze(engineered)
        console.print(
            f"  Completed in {agent_result.turns_used} turn(s) with "
            f"{len(agent_result.tool_calls)} Joern/repo tool call(s); "
            f"confirmed {len(agent_result.findings)} finding(s)."
        )

    report = AnalysisReport(
        base_sha=diff.base_sha,
        head_sha=diff.head_sha,
        model=settings.gemini_model,
        cpp_files_indexed=cpg_result.cpp_file_count,
        changed_cpp_files=len(diff.changed_files),
        taint_slices_found=len(slices),
        taint_slices_analyzed=len(engineered.selected_slices),
        agent_turns_used=agent_result.turns_used,
        prompt_tokens=agent_result.prompt_tokens,
        output_tokens=agent_result.output_tokens,
        tool_calls=agent_result.tool_calls,
        findings=agent_result.findings,
        executive_summary=agent_result.executive_summary,
    )

    json_path, md_path = write_report_artifacts(report, settings.resolved_work_dir)
    write_github_outputs(report, json_path, md_path)
    write_github_step_summary(report)

    # Stage 5: Publish GitHub PR review
    if settings.dry_run:
        console.print(
            f"[bold]Stage 5/5:[/bold] Dry-run enabled — wrote `{md_path}` and `{json_path}`."
        )
    elif settings.github_token and repository and pr_number is not None:
        console.print(
            f"[bold]Stage 5/5:[/bold] Publishing review to `{repository}` PR #{pr_number}..."
        )
        with GitHubPRReporter(
            token=settings.github_token,
            repository=repository,
            pr_number=pr_number,
            api_url=settings.github_api_url,
        ) as reporter:
            publish_result = reporter.publish(report, diff)
        if publish_result.get("skipped"):
            console.print(
                f"  [yellow]Skipped PR comment ({publish_result.get('reason', 'insufficient permissions')}); "
                f"saved local report to `{md_path}`.[/yellow]"
            )
        else:
            console.print("  GitHub PR review posted.")
    else:
        console.print(
            "[yellow]Stage 5/5:[/yellow] GitHub PR context or token unavailable — "
            f"saved local report to `{md_path}`."
        )

    return report
