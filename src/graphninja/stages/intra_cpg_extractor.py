"""Stage 2: Export intra-procedural MegaVul-format function CPGs via Joern v2.0.x."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from graphninja.config import GraphNinjaSettings
from graphninja.models import CPGBuildResult, IntraFunctionCPG, PRDiffContext


def _read_function_source(
    source_root: Path,
    file_path: str,
    start_line: int,
    end_line: int,
) -> str:
    """Read numbered source lines `[start_line, end_line]` from disk."""
    candidate = (source_root / file_path.lstrip("/")).resolve()
    try:
        candidate.relative_to(source_root.resolve())
    except ValueError:
        return ""
    if not candidate.is_file():
        return ""
    lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    s_idx = max(0, start_line - 1)
    e_idx = min(len(lines), max(end_line, start_line))
    return "\n".join(f"{i + 1:>4}: {lines[i]}" for i in range(s_idx, e_idx))


def load_exported_intra_cpgs(
    cpg_dir: Path,
    source_root: Path,
    diff: PRDiffContext,
) -> list[IntraFunctionCPG]:
    """Load exported MegaVul-compatible intra-procedural function CPG JSONs."""
    exported: list[IntraFunctionCPG] = []
    for json_path in sorted(cpg_dir.glob("*.json")):
        if json_path.name == "manifest.json":
            continue
        data = json.loads(json_path.read_text(encoding="utf-8"))
        meta = data.get("metadata") or {}
        file_path = str(meta.get("file_path") or "")
        start_line = int(meta.get("start_line") or 1)
        end_line = int(meta.get("end_line") or start_line)

        cf = diff.get_file(file_path)
        mod_lines = sorted(cf.added_lines) if cf is not None else []
        diff_snippet = (
            cf.format_diff_for_range(start_line, end_line) if cf is not None else ""
        )
        source_code = _read_function_source(
            source_root, file_path, start_line, end_line
        )

        nodes = data.get("nodes") or []
        edges = data.get("edges") or []
        raw_rdef = meta.get("reaching_def_edges")
        rdef_count = (
            int(raw_rdef)
            if isinstance(raw_rdef, (int, float, str))
            else sum(1 for e in edges if e.get("etype") == "REACHING_DEF")
        )

        exported.append(
            IntraFunctionCPG(
                file_path=file_path,
                function_name=str(meta.get("function_name") or json_path.stem),
                full_name=str(
                    meta.get("full_name") or meta.get("function_name") or json_path.stem
                ),
                start_line=start_line,
                end_line=end_line,
                total_method_nodes=int(meta.get("total_method_nodes") or len(nodes)),
                exported_nodes=int(meta.get("exported_nodes") or len(nodes)),
                was_sliced=bool(meta.get("was_sliced", False)),
                slice_mode=str(meta.get("slice_mode") or "auto"),
                reaching_def_edges=rdef_count,
                cpg_json=data,
                taint_paths=list(data.get("taint_paths") or []),
                source_code=source_code,
                modified_lines=mod_lines,
                diff_snippet=diff_snippet,
            )
        )
    return exported


def extract_intra_function_cpgs(
    settings: GraphNinjaSettings,
    cpg_result: CPGBuildResult | None,
    diff: PRDiffContext,
) -> list[IntraFunctionCPG]:
    """Run Joern v2.0.x `export_pr_cpgs.sc` (or load pre-exported CPGs if configured)."""
    if settings.cpg_input_dir is not None:
        return load_exported_intra_cpgs(
            cpg_dir=settings.cpg_input_dir,
            source_root=settings.repo_path,
            diff=diff,
        )

    if cpg_result is None:
        return []

    script_path = settings.joern_script_path
    if not script_path.is_file():
        raise FileNotFoundError(
            f"Joern intra-procedural export script not found at `{script_path}`."
        )

    out_dir = settings.resolved_work_dir / "cpg_out"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["JAVA_OPTS"] = settings.joern_java_opts

    cmd = [
        settings.joern_bin,
        "--script",
        str(script_path),
        "--param",
        f"cpgFile={cpg_result.cpg_path}",
        "--param",
        f"manifestFile={cpg_result.manifest_path}",
        "--param",
        f"outDir={out_dir}",
        "--param",
        f"sliceMode={settings.slice_mode}",
        "--param",
        f"sliceNodeThreshold={settings.slice_node_threshold}",
        "--param",
        f"maxNodes={settings.max_graph_nodes}",
    ]

    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=settings.joern_export_timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(
            f"Stage 2 (joern export_pr_cpgs.sc) timed out after {settings.joern_export_timeout_s}s."
        ) from exc

    if proc.returncode != 0:
        raise RuntimeError(
            f"Stage 2 (joern export_pr_cpgs.sc) failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout[-1500:]}\nSTDERR:\n{proc.stderr[-1500:]}"
        )

    return load_exported_intra_cpgs(
        cpg_dir=out_dir,
        source_root=cpg_result.stage_dir,
        diff=diff,
    )
