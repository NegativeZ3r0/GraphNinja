"""End-to-end GraphNinja v0.2.0 (Experimental) 5-stage Agentic SAST pipeline orchestrator."""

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
from graphninja.llm.agent import AgentResult, GeminiSecurityAgent
from graphninja.llm.tools import JoernToolRegistry
from graphninja.models import AnalysisReport, CPGBuildResult
from graphninja.stages.cpg_builder import build_diff_scoped_cpg, resolve_joern_binary
from graphninja.stages.gnn_ranker import FastVulnGNNRanker
from graphninja.stages.intra_cpg_extractor import extract_intra_function_cpgs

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
        fh.write(f"gnn-flagged-count={report.gnn_flagged_count}\n")
        fh.write(f"report-json={json_path}\n")
        fh.write(f"report-markdown={md_path}\n")


def run_pipeline(settings: GraphNinjaSettings) -> AnalysisReport:
    """Execute all five GraphNinja v0.2.0 stages (Joern v2.0.x + FastVulnGNN + Gemini)."""
    repository, pr_number, resolved_base = resolve_pr_context_from_env(settings)

    console.rule(
        "[bold purple]GraphNinja v0.2.0 (Experimental) — Intra-Procedural CPG + FastVulnGNN[/bold purple]"
    )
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
            gnn_threshold=settings.gnn_threshold,
            executive_summary="No C/C++ source or header files were modified in this pull request.",
        )
        json_path, md_path = write_report_artifacts(report, settings.resolved_work_dir)
        write_github_outputs(report, json_path, md_path)
        write_github_step_summary(report)
        return report

    cpg_result: CPGBuildResult | None = None
    if settings.cpg_input_dir is None:
        settings = settings.model_copy(
            update={
                "joern_parse_bin": resolve_joern_binary(settings.joern_parse_bin),
                "joern_bin": resolve_joern_binary(settings.joern_bin),
            }
        )
        # Stage 1: Diff-scoped Joern v2.0.x CPG build (modified C/C++ files + depth-1 headers)
        console.print(
            "[bold]Stage 1/5:[/bold] Building diff-scoped Joern v2.0.x CPG for PR changes..."
        )
        cpg_result = build_diff_scoped_cpg(settings, diff)
        console.print(
            f"  Built `{cpg_result.cpg_path.name}` across {cpg_result.cpp_file_count} staged C/C++ file(s) "
            f"in {cpg_result.build_seconds}s."
        )
    else:
        console.print(
            f"[bold]Stage 1/5:[/bold] Using pre-exported CPGs from `{settings.cpg_input_dir}`."
        )

    # Stage 2: Intra-procedural function CPG export (MegaVul format via Joern v2.0.x)
    console.print(
        "[bold]Stage 2/5:[/bold] Extracting intra-procedural function CPGs..."
    )
    functions = extract_intra_function_cpgs(
        settings=settings,
        cpg_result=cpg_result,
        diff=diff,
    )
    console.print(
        f"  Extracted {len(functions)} modified intra-procedural function CPG(s)."
    )

    # Stage 3: FastVulnGNN filtering, ranking & context engineering
    console.print(
        f"[bold]Stage 3/5:[/bold] Filtering & ranking intra-procedural CPGs with FastVulnGNN "
        f"(threshold={settings.gnn_threshold:.2f})..."
    )
    ranker = FastVulnGNNRanker(settings=settings)
    ranking = ranker.rank_and_filter(functions)
    for score in ranking.scores_summary:
        tag = "[red]FLAGGED[/red]" if score.flagged else "[dim]filtered[/dim]"
        console.print(
            f"  {tag} `{score.file_path}::{score.function_name}` "
            f"prob={score.vuln_prob:.4f} (nodes={score.num_nodes}, edges={score.num_edges})"
        )
    console.print(
        f"  FastVulnGNN scored {len(ranking.all_scored)} function(s); "
        f"{len(ranking.flagged)} flagged (>= {settings.gnn_threshold:.2f}); "
        f"{len(ranking.selected)} forwarded to Stage 4."
    )

    engineered = build_llm_context(
        diff=diff,
        candidates=ranking.selected,
        total_extracted=len(ranking.all_scored),
        gnn_threshold=settings.gnn_threshold,
        dropped_candidates=ranking.dropped_count,
        max_context_chars=settings.max_context_chars,
    )

    # Stage 4: Gemini agentic review (only invoked when FastVulnGNN flags >= 1 candidate)
    if not engineered.selected_candidates:
        console.print(
            "[bold]Stage 4/5:[/bold] No functions exceeded FastVulnGNN threshold — skipping Gemini API call."
        )
        agent_result = AgentResult(
            executive_summary=(
                f"FastVulnGNN scored {len(ranking.all_scored)} modified C/C++ function(s) "
                f"and none met the vulnerability threshold ({settings.gnn_threshold:.2f})."
            ),
            findings=[],
            turns_used=0,
        )
    else:
        console.print(
            f"[bold]Stage 4/5:[/bold] Running Gemini ({settings.gemini_model}) on "
            f"{len(engineered.selected_candidates)} GNN-ranked candidate(s)..."
        )
        if cpg_result is not None:
            with JoernSession(
                settings=settings, cpg_path=cpg_result.cpg_path
            ) as joern_session:
                registry = JoernToolRegistry(
                    session=joern_session, repo_path=settings.repo_path
                )
                agent = GeminiSecurityAgent(settings=settings, tool_registry=registry)
                agent_result = agent.analyze(engineered)
        else:
            # Offline pre-exported CPG mode without a live cpg.bin server
            class _NoOpSession:
                def query_json(self, cpgql: str) -> dict[str, object]:
                    _ = cpgql
                    return {
                        "note": "Live Joern server unavailable in pre-exported CPG mode; use `read_file`."
                    }

            registry = JoernToolRegistry(
                session=_NoOpSession(), repo_path=settings.repo_path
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
        cpp_files_indexed=cpg_result.cpp_file_count if cpg_result is not None else 0,
        changed_cpp_files=len(diff.changed_files),
        functions_extracted=len(functions),
        gnn_flagged_count=len(ranking.flagged),
        gnn_candidates_analyzed=len(engineered.selected_candidates),
        gnn_threshold=settings.gnn_threshold,
        gnn_scores=ranking.scores_summary,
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
