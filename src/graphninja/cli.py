"""Typer CLI for local runs (`graphninja analyze`) and GitHub Actions (`graphninja action`)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal

import typer
from rich.console import Console

from graphninja import __version__
from graphninja.config import GraphNinjaSettings, Severity
from graphninja.pipeline import run_pipeline

app = typer.Typer(
    name="graphninja",
    help="GraphNinja v0.2.0 (Experimental) — Intra-Procedural Joern v2.0.x CPG + FastVulnGNN + Gemini SAST.",
    no_args_is_help=True,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"graphninja {__version__}")
        raise typer.Exit(code=0)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show GraphNinja version and exit.",
        ),
    ] = False,
) -> None:
    """GraphNinja CLI root options."""
    _ = version


def _execute_and_check(settings: GraphNinjaSettings, label: str) -> None:
    try:
        report = run_pipeline(settings)
    except (FileNotFoundError, TimeoutError, ValueError, RuntimeError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from None

    if report.should_fail(settings.fail_on_severity):
        console.print(
            f"[bold red]Failing {label}:[/bold red] highest severity `{report.highest_severity.value}` "
            f">= threshold `{settings.fail_on_severity.value}`."
        )
        raise typer.Exit(code=1)


@app.command()
def analyze(
    repo: Annotated[
        Path, typer.Option(help="Path to the C/C++ git repository.")
    ] = Path("."),
    base_sha: Annotated[str, typer.Option(help="Base commit SHA or branch name.")] = "",
    head_sha: Annotated[
        str, typer.Option(help="Feature branch commit SHA or ref.")
    ] = "HEAD",
    model: Annotated[
        str, typer.Option(help="Google Gemini model name.")
    ] = "gemini-4-hydrogen",
    gnn_threshold: Annotated[
        float,
        typer.Option(help="FastVulnGNN vulnerability probability threshold (0.0-1.0)."),
    ] = 0.50,
    max_candidates: Annotated[
        int,
        typer.Option(help="Maximum GNN-ranked functions forwarded to Gemini."),
    ] = 15,
    slice_mode: Annotated[
        str,
        typer.Option(help="Intra-procedural CPG slicing mode: auto, always, or never."),
    ] = "auto",
    model_path: Annotated[
        Path | None,
        typer.Option(help="Optional local path to FastVulnGNN best_model.pt."),
    ] = None,
    cpg_input_dir: Annotated[
        Path | None,
        typer.Option(
            help="Optional directory of pre-exported MegaVul CPG JSONs (skips Joern)."
        ),
    ] = None,
    max_turns: Annotated[
        int, typer.Option(help="Maximum Gemini tool-calling turns.")
    ] = 12,
    java_opts: Annotated[str, typer.Option(help="JVM flags for Joern.")] = "-Xmx4g",
    fail_on: Annotated[
        Severity, typer.Option(help="Minimum severity that exits non-zero.")
    ] = Severity.HIGH,
    dry_run: Annotated[
        bool, typer.Option(help="Skip GitHub API calls and write local reports only.")
    ] = True,
) -> None:
    """Run GraphNinja v0.2.0 locally against a C/C++ repository diff."""
    normalized_slice: Literal["auto", "always", "never"]
    s_mode = slice_mode.strip().lower()
    if s_mode == "always":
        normalized_slice = "always"
    elif s_mode == "never":
        normalized_slice = "never"
    else:
        normalized_slice = "auto"

    kwargs: dict[str, object] = {
        "repo_path": repo,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "gemini_model": model,
        "gnn_threshold": gnn_threshold,
        "max_candidates": max_candidates,
        "slice_mode": normalized_slice,
        "max_agent_turns": max_turns,
        "joern_java_opts": java_opts,
        "fail_on_severity": fail_on,
        "dry_run": dry_run,
        "cpg_input_dir": cpg_input_dir,
    }
    if model_path is not None:
        kwargs["gnn_model_path"] = model_path

    settings = GraphNinjaSettings(**kwargs)  # type: ignore[arg-type]
    _execute_and_check(settings, label="check")


@app.command()
def action(
    repo: Annotated[
        Path, typer.Option(help="Checked-out repository directory.")
    ] = Path("."),
) -> None:
    """Run GraphNinja v0.2.0 inside a GitHub Action container using GRAPHNINJA_* env vars."""
    settings = GraphNinjaSettings(repo_path=repo)
    _execute_and_check(settings, label="Action")


if __name__ == "__main__":
    app()
