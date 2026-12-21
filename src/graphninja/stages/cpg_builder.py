"""Stage 1: Build full-codebase C/C++ Code Property Graph (CPG) for the feature branch."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

from graphninja.config import GraphNinjaSettings
from graphninja.git.diff_parser import is_cpp_file
from graphninja.models import CPGBuildResult

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".graphninja",
        ".venv",
        "node_modules",
        "build",
        "cmake-build-debug",
        "cmake-build-release",
        "third_party",
        "vendor",
    }
)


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
        "Install Joern CLI or set JOERN_HOME / GRAPHNINJA_JOERN_BIN."
    )


def count_cpp_files(repo_path: Path, extensions: tuple[str, ...]) -> int:
    """Count C/C++ source and header files in the checked-out feature branch."""
    total = 0
    for _root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in _IGNORED_DIRS and not d.startswith(".")]
        for filename in files:
            if is_cpp_file(filename, extensions):
                total += 1
    return total


def build_feature_branch_cpg(settings: GraphNinjaSettings) -> CPGBuildResult:
    """Run `joern-parse` across the full C/C++ codebase on the checked-out feature branch."""
    repo_root = settings.repo_path.resolve()
    work_dir = settings.resolved_work_dir
    work_dir.mkdir(parents=True, exist_ok=True)
    cpg_path = work_dir / "cpg.bin"

    cpp_count = count_cpp_files(repo_root, settings.target_extensions)
    if cpp_count == 0:
        raise FileNotFoundError(f"No C/C++ files found under {repo_root}")

    env = os.environ.copy()
    env["JAVA_OPTS"] = settings.joern_java_opts

    cmd = [
        settings.joern_parse_bin,
        "--language",
        "c",
        str(repo_root),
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
        source_root=repo_root,
        cpp_file_count=cpp_count,
        build_seconds=round(elapsed, 2),
    )
