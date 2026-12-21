"""Tests for Stage 1 Joern binary resolution."""

from __future__ import annotations

from pathlib import Path

import pytest

from graphninja.stages.cpg_builder import resolve_joern_binary


def test_resolve_joern_binary_accepts_direct_file_path(tmp_path: Path) -> None:
    fake_bin = tmp_path / "joern-parse"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")

    resolved = resolve_joern_binary(str(fake_bin))

    assert Path(resolved) == fake_bin.resolve()


def test_resolve_joern_binary_falls_back_to_joern_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_bin = tmp_path / "joern-parse"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setenv("JOERN_HOME", str(tmp_path))
    monkeypatch.setattr(
        "graphninja.stages.cpg_builder.shutil.which", lambda _name: None
    )

    resolved = resolve_joern_binary("joern-parse")

    assert Path(resolved) == fake_bin.resolve()


def test_resolve_joern_binary_raises_clear_error_when_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("JOERN_HOME", str(tmp_path))
    monkeypatch.setattr(
        "graphninja.stages.cpg_builder.shutil.which", lambda _name: None
    )

    with pytest.raises(
        FileNotFoundError, match="not found on PATH or under JOERN_HOME"
    ):
        resolve_joern_binary("nonexistent-joern-binary")
