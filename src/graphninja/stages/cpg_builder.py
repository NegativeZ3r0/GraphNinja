"""Stage 1: Build diff-scoped C/C++ Code Property Graph (CPG) with Joern v2.0.x."""

from __future__ import annotations

import json
import os
import posixpath
import re
import shutil
import subprocess
import time
from collections.abc import Collection
from pathlib import Path

from graphninja.config import DEFAULT_IGNORED_DIRS, GraphNinjaSettings
from graphninja.git.diff_parser import is_cpp_file
from graphninja.models import CPGBuildResult, PRDiffContext

_LOCAL_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.MULTILINE)


def resolve_joern_binary(binary: str) -> str:
    """Resolve a Joern executable via direct path, PATH, or JOERN_HOME."""
    candidate = Path(binary)
    if candidate.is_file():
        return str(candidate.resolve())

    found = shutil.which(binary)
    if found:
        return found

    search_dirs: list[Path] = []
    joern_home = os.environ.get("JOERN_HOME", "").strip()
    if joern_home:
        search_dirs.append(Path(joern_home))
    search_dirs.append(Path("/opt/joern/joern-cli"))

    for base_dir in search_dirs:
        probe = base_dir / binary
        if probe.is_file():
            return str(probe.resolve())

    raise FileNotFoundError(
        f"Joern binary `{binary}` was not found on PATH or under JOERN_HOME. "
        "Install Joern v2.0.x CLI or set JOERN_HOME / GRAPHNINJA_JOERN_BIN."
    )


def count_cpp_files(
    repo_path: Path,
    extensions: tuple[str, ...],
    ignored_dirs: Collection[str] = DEFAULT_IGNORED_DIRS,
) -> int:
    """Count C/C++ source and header files in a directory tree."""
    ignored = frozenset(ignored_dirs)
    total = 0
    for _root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in ignored and not d.startswith(".")]
        for filename in files:
            if is_cpp_file(filename, extensions):
                total += 1
    return total


def _normalize_repo_rel_path(rel_path: str) -> str | None:
    norm = posixpath.normpath(rel_path.replace("\\", "/")).lstrip("/")
    if not norm or norm in {".", ".."} or norm.startswith("../"):
        return None
    return norm


def _is_git_repo(repo_path: Path) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo_path), "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def _read_repo_file_bytes(
    repo_root: Path,
    rel_path: str,
    head_sha: str | None = None,
    use_git: bool = False,
) -> bytes | None:
    norm = _normalize_repo_rel_path(rel_path)
    if norm is None:
        return None

    if use_git and head_sha:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "show", f"{head_sha}:{norm}"],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout

    abs_file = (repo_root / norm).resolve()
    try:
        abs_file.relative_to(repo_root)
    except ValueError:
        return None
    if not abs_file.is_file():
        return None
    try:
        return abs_file.read_bytes()
    except OSError:
        return None


def _discover_local_headers(
    repo_root: Path,
    rel_file_path: str,
    source_text: str,
    head_sha: str | None = None,
    use_git: bool = False,
) -> list[tuple[str, bytes]]:
    """Depth-1 resolution of local `#include "..."` headers for a C/C++ file."""
    headers: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    parent_dir = posixpath.dirname(rel_file_path.replace("\\", "/"))

    for match in _LOCAL_INCLUDE_RE.finditer(source_text):
        inc_rel = match.group(1).replace("\\", "/")
        raw_candidates = [
            posixpath.join(parent_dir, inc_rel) if parent_dir else inc_rel,
            inc_rel,
            posixpath.join("include", inc_rel),
            posixpath.join("src", inc_rel),
        ]
        for raw_cand in raw_candidates:
            cand_norm = _normalize_repo_rel_path(raw_cand)
            if cand_norm is None or cand_norm in seen:
                continue
            content = _read_repo_file_bytes(
                repo_root, cand_norm, head_sha=head_sha, use_git=use_git
            )
            if content is not None:
                seen.add(cand_norm)
                headers.append((cand_norm, content))
                break
    return headers


def stage_pr_cpp_files(
    repo_path: Path,
    diff: PRDiffContext,
    stage_dir: Path,
    head_sha: str | None = None,
) -> dict[str, list[int]]:
    """Stage PR-modified C/C++ files and depth-1 local headers into `stage_dir`.

    Returns the manifest mapping `{rel_path: sorted_modified_lines}`.
    """
    repo_root = repo_path.resolve()
    use_git = bool(head_sha) and _is_git_repo(repo_root)

    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    manifest: dict[str, list[int]] = {}
    staged_rel_paths: set[str] = set()

    for cf in diff.changed_files:
        if cf.status == "deleted":
            continue
        norm_rel = _normalize_repo_rel_path(cf.path)
        if norm_rel is None:
            continue

        content = _read_repo_file_bytes(
            repo_root, norm_rel, head_sha=head_sha, use_git=use_git
        )
        if content is None:
            continue

        dest = stage_dir / norm_rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
        staged_rel_paths.add(norm_rel)

        mod_lines: set[int] = set(cf.added_lines)
        if not mod_lines:
            for hunk in cf.hunks:
                for line_no in range(hunk.new_start, hunk.new_end + 1):
                    mod_lines.add(line_no)
        manifest[cf.path] = sorted(mod_lines)

        source_text = content.decode("utf-8", errors="replace")
        for hdr_rel, hdr_bytes in _discover_local_headers(
            repo_root, norm_rel, source_text, head_sha=head_sha, use_git=use_git
        ):
            if hdr_rel not in staged_rel_paths:
                hdr_dest = stage_dir / hdr_rel
                hdr_dest.parent.mkdir(parents=True, exist_ok=True)
                hdr_dest.write_bytes(hdr_bytes)
                staged_rel_paths.add(hdr_rel)

    return manifest


def build_diff_scoped_cpg(
    settings: GraphNinjaSettings,
    diff: PRDiffContext,
) -> CPGBuildResult:
    """Stage PR-modified C/C++ files + depth-1 headers and build `cpg.bin` via Joern v2.0.x."""
    repo_root = settings.repo_path.resolve()
    work_dir = settings.resolved_work_dir
    work_dir.mkdir(parents=True, exist_ok=True)

    stage_dir = work_dir / "staged_src"
    manifest_path = work_dir / "manifest.json"
    cpg_path = work_dir / "cpg.bin"

    manifest = stage_pr_cpp_files(
        repo_path=repo_root,
        diff=diff,
        stage_dir=stage_dir,
        head_sha=settings.head_sha,
    )
    if not manifest:
        raise FileNotFoundError(
            f"No readable PR-modified C/C++ files could be staged under {repo_root}"
        )

    manifest_path.write_text(
        json.dumps({"files": manifest}, indent=2), encoding="utf-8"
    )
    cpp_count = count_cpp_files(
        stage_dir, settings.target_extensions, settings.ignored_dirs
    )

    env = os.environ.copy()
    env["JAVA_OPTS"] = settings.joern_java_opts

    cmd = [
        settings.joern_parse_bin,
        str(stage_dir),
        "--language",
        "c",
        "--output",
        str(cpg_path),
    ]

    started = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=settings.joern_parse_timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(
            f"Stage 1 (joern-parse) timed out after {settings.joern_parse_timeout_s}s."
        ) from exc
    elapsed = time.perf_counter() - started

    if proc.returncode != 0 or not cpg_path.exists():
        raise RuntimeError(
            f"Stage 1 (joern-parse) failed (exit {proc.returncode}):\n"
            f"STDERR: {proc.stderr[-1500:]}\nSTDOUT: {proc.stdout[-500:]}"
        )

    return CPGBuildResult(
        cpg_path=cpg_path,
        stage_dir=stage_dir,
        manifest_path=manifest_path,
        source_root=repo_root,
        cpp_file_count=cpp_count,
        build_seconds=round(elapsed, 2),
    )
