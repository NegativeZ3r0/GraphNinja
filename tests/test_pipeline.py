"""Smoke tests for CLI and pipeline orchestration."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from graphninja import __version__, cli
from graphninja.config import GraphNinjaSettings
from graphninja.models import PRDiffContext
from graphninja.pipeline import run_pipeline


def test_cli_app_is_importable() -> None:
    assert cli.app is not None


def test_run_pipeline_skips_when_no_cpp_files_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output_file = tmp_path / "github_output.txt"
    summary_file = tmp_path / "github_summary.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    monkeypatch.setattr(
        "graphninja.pipeline.compute_git_diff",
        lambda **_kwargs: PRDiffContext(
            base_sha="aaa", head_sha="bbb", changed_files=[]
        ),
    )

    settings = GraphNinjaSettings(
        repo_path=tmp_path,
        base_sha="aaa",
        head_sha="bbb",
        dry_run=True,
    )
    report = run_pipeline(settings)

    assert report.changed_cpp_files == 0
    assert report.findings == []
    assert (tmp_path / ".graphninja" / "graphninja-report.json").is_file()
    assert (tmp_path / ".graphninja" / "graphninja-report.md").is_file()
    assert "findings-count=0" in output_file.read_text(encoding="utf-8")
    assert "GraphNinja Agentic SAST Report" in summary_file.read_text(encoding="utf-8")


def test_cli_version_flag() -> None:
    runner = CliRunner()
    result = runner.invoke(cli.app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output
