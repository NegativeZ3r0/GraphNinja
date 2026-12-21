"""Tests for Git unified diff parsing."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from graphninja.git.diff_parser import compute_git_diff, parse_unified_diff

SAMPLE_DIFF = """\
diff --git a/README.md b/README.md
index 1111111..2222222 100644
--- a/README.md
+++ b/README.md
@@ -1,2 +1,3 @@
 # Demo
+Added docs
diff --git a/src/parser.cpp b/src/parser.cpp
index 3333333..4444444 100644
--- a/src/parser.cpp
+++ b/src/parser.cpp
@@ -10,4 +10,6 @@ int parse_packet(const char* raw_input, PacketHeader* out) {
     if (!raw_input || !out) {
         return -1;
     }
+    std::strcpy(out->payload, raw_input);
+    out->length = std::strlen(out->payload);
     return 0;
 }
"""


def test_parse_unified_diff_filters_non_cpp_and_tracks_lines() -> None:
    diff = parse_unified_diff(SAMPLE_DIFF, base_sha="abc123", head_sha="def456")
    assert len(diff.changed_files) == 1
    cf = diff.changed_files[0]
    assert cf.path == "src/parser.cpp"
    assert cf.status == "modified"
    assert cf.added_lines == [13, 14]
    assert diff.is_line_in_diff("src/parser.cpp", 13) is True
    assert diff.is_line_in_diff("src/parser.cpp", 99) is False


def test_compute_git_diff_reports_shallow_clone_hint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _fake_run(
        *_args: object, check: bool = False, **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        if check:
            raise subprocess.CalledProcessError(
                returncode=128, cmd=["git", "diff"], stderr="fatal: bad revision 'abc'"
            )
        return subprocess.CompletedProcess(
            args=["git", "diff"],
            returncode=128,
            stdout="",
            stderr="fatal: no merge base",
        )

    monkeypatch.setattr("graphninja.git.diff_parser.subprocess.run", _fake_run)

    with pytest.raises(RuntimeError, match="fetch-depth: 0"):
        compute_git_diff(repo_path=tmp_path, base_sha="abc", head_sha="HEAD")
