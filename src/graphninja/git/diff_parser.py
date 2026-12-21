"""Git unified diff extraction and C/C++ hunk parsing."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from graphninja.config import DEFAULT_CPP_EXTENSIONS
from graphninja.models import ChangedFile, DiffHunk, PRDiffContext

_DIFF_HEADER_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def is_cpp_file(
    path: str, extensions: tuple[str, ...] = DEFAULT_CPP_EXTENSIONS
) -> bool:
    """Return True if path has a C/C++ source or header extension."""
    suffix = Path(path).suffix.lower()
    return suffix in extensions


def parse_unified_diff(
    diff_text: str,
    base_sha: str,
    head_sha: str,
    extensions: tuple[str, ...] = DEFAULT_CPP_EXTENSIONS,
) -> PRDiffContext:
    """Parse a unified `git diff -U3` string into C/C++ ChangedFile hunks."""
    changed_files: list[ChangedFile] = []
    current_file: ChangedFile | None = None
    current_hunk: DiffHunk | None = None
    new_line_cursor = 0

    for raw_line in diff_text.splitlines():
        header_match = _DIFF_HEADER_RE.match(raw_line)
        if header_match:
            if current_file is not None and is_cpp_file(current_file.path, extensions):
                changed_files.append(current_file)
            new_path = header_match.group(2)
            current_file = ChangedFile(path=new_path, status="modified")
            current_hunk = None
            continue

        if current_file is None:
            continue

        if raw_line.startswith("new file mode"):
            current_file.status = "added"
            continue
        if raw_line.startswith("deleted file mode"):
            current_file.status = "deleted"
            continue
        if raw_line.startswith("rename to "):
            current_file.status = "renamed"
            current_file.path = raw_line.removeprefix("rename to ").strip()
            continue

        hunk_match = _HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            old_start = int(hunk_match.group(1))
            old_count = (
                int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            )
            new_start = int(hunk_match.group(3))
            new_count = (
                int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
            )
            current_hunk = DiffHunk(
                old_start=old_start,
                old_count=old_count,
                new_start=new_start,
                new_count=new_count,
                header=hunk_match.group(5).strip(),
                patch_lines=[raw_line],
            )
            current_file.hunks.append(current_hunk)
            new_line_cursor = new_start
            continue

        if current_hunk is not None:
            current_hunk.patch_lines.append(raw_line)
            if raw_line.startswith("+") and not raw_line.startswith("+++"):
                current_file.added_lines.append(new_line_cursor)
                new_line_cursor += 1
            elif raw_line.startswith("-") and not raw_line.startswith("---"):
                continue
            elif not raw_line.startswith("\\"):
                new_line_cursor += 1

    if current_file is not None and is_cpp_file(current_file.path, extensions):
        changed_files.append(current_file)

    return PRDiffContext(
        base_sha=base_sha, head_sha=head_sha, changed_files=changed_files
    )


def compute_git_diff(
    repo_path: Path,
    base_sha: str,
    head_sha: str = "HEAD",
    extensions: tuple[str, ...] = DEFAULT_CPP_EXTENSIONS,
) -> PRDiffContext:
    """Run `git diff` between base_sha and head_sha and parse changed C/C++ files."""
    resolved_base = base_sha.strip() or _infer_default_base(repo_path, head_sha)
    cmd = [
        "git",
        "-C",
        str(repo_path),
        "diff",
        "--unified=3",
        f"{resolved_base}...{head_sha}",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        # Fallback to two-dot diff when merge-base is unavailable (shallow clone)
        fallback_cmd = [
            "git",
            "-C",
            str(repo_path),
            "diff",
            "--unified=3",
            resolved_base,
            head_sha,
        ]
        try:
            proc = subprocess.run(
                fallback_cmd, capture_output=True, text=True, check=True
            )
        except subprocess.CalledProcessError as exc:
            stderr = (exc.stderr or "").strip()
            raise RuntimeError(
                f"Failed to compute git diff between `{resolved_base}` and `{head_sha}`. "
                "Ensure the repository is checked out with full history (e.g. `fetch-depth: 0` "
                f"in actions/checkout). Git stderr: {stderr}"
            ) from exc
    return parse_unified_diff(
        proc.stdout,
        base_sha=resolved_base,
        head_sha=head_sha,
        extensions=extensions,
    )


def _infer_default_base(repo_path: Path, head_sha: str) -> str:
    """Infer a sensible base commit when no explicit base SHA was supplied."""
    for candidate in (
        "origin/main",
        "origin/master",
        "main",
        "master",
        f"{head_sha}~1",
    ):
        check = subprocess.run(
            ["git", "-C", str(repo_path), "rev-parse", "--verify", candidate],
            capture_output=True,
            text=True,
            check=False,
        )
        if check.returncode == 0:
            return candidate
    return f"{head_sha}~1"
