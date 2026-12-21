"""Typer CLI for local runs (`graphninja analyze`) and GitHub Actions (`graphninja action`)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from graphninja import __version__
from graphninja.config import GraphNinjaSettings, Severity
from graphninja.pipeline import run_pipeline

app = typer.Typer(
    name="graphninja",
    help="GraphNinja — Agentic C/C++ SAST pipeline powered by Joern CPG + Google Gemini.",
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
    max_turns: Annotated[
        int, typer.Option(help="Maximum Gemini tool-calling turns.")
    ] = 12,
    max_slices: Annotated[
        int, typer.Option(help="Maximum taint slices in LLM context.")
    ] = 25,
    java_opts: Annotated[str, typer.Option(help="JVM flags for Joern.")] = "-Xmx4g",
    fail_on: Annotated[
        Severity, typer.Option(help="Minimum severity that exits non-zero.")
    ] = Severity.HIGH,
    dry_run: Annotated[
        bool, typer.Option(help="Skip GitHub API calls and write local reports only.")
    ] = True,
) -> None:
    """Run GraphNinja locally against a C/C++ repository diff."""
    settings = GraphNinjaSettings(
        repo_path=repo,
        base_sha=base_sha,
        head_sha=head_sha,
        gemini_model=model,
        max_agent_turns=max_turns,
        max_slices=max_slices,
        joern_java_opts=java_opts,
        fail_on_severity=fail_on,
        dry_run=dry_run,
    )
    _execute_and_check(settings, label="check")


@app.command()
def action(
    repo: Annotated[
        Path, typer.Option(help="Checked-out repository directory.")
    ] = Path("."),
) -> None:
    """Run GraphNinja inside a GitHub Action container using GRAPHNINJA_* env vars."""
    settings = GraphNinjaSettings(repo_path=repo)
    _execute_and_check(settings, label="Action")


if __name__ == "__main__":
    app()
