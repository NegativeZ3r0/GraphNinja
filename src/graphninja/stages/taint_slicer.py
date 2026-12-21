"""Stage 2: Inter-procedural taint slicing around PR changes for well-known C/C++ sources & sinks."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol

from graphninja.joern.queries import SINK_LOOKUP, build_pr_taint_slice_query
from graphninja.models import PRDiffContext, TaintSlice, TaintStep


class QueryExecutor(Protocol):
    """Protocol satisfied by JoernSession (or a test double)."""

    def query_json(self, cpgql: str) -> dict[str, Any]: ...


def _read_snippet(
    repo_path: Path, rel_path: str, center_line: int, radius: int = 12
) -> str:
    """Read numbered source lines surrounding a sink for immediate LLM grounding."""
    if center_line <= 0:
        return ""
    candidate = (repo_path / rel_path.lstrip("/")).resolve()
    try:
        candidate.relative_to(repo_path.resolve())
    except ValueError:
        return ""
    if not candidate.is_file():
        return ""
    lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(1, center_line - radius)
    end = min(len(lines), center_line + radius)
    return "\n".join(f"{idx:>4}: {lines[idx - 1]}" for idx in range(start, end + 1))


def _normalize_repo_relpath(raw_file: str, repo_path: Path) -> str:
    """Convert absolute Joern file paths into repo-relative POSIX paths."""
    if not raw_file or raw_file == "<unknown>":
        return "<unknown>"
    try:
        rel = Path(raw_file).resolve().relative_to(repo_path.resolve())
        return rel.as_posix()
    except ValueError:
        return raw_file.lstrip("./")


def extract_pr_taint_slices(
    session: QueryExecutor,
    diff: PRDiffContext,
    repo_path: Path,
    max_flows: int = 50,
) -> list[TaintSlice]:
    """Run Stage 2 taint slicing in Joern anchored to PR-changed C/C++ files."""
    changed_paths = diff.file_paths
    if not changed_paths:
        return []

    query = build_pr_taint_slice_query(changed_files=changed_paths, max_flows=max_flows)
    raw = session.query_json(query)

    slices: list[TaintSlice] = []
    seen_signatures: set[tuple[str, int, str]] = set()

    for idx, item in enumerate(raw.get("slices", []), start=1):
        raw_steps = item.get("steps", [])
        if not raw_steps:
            continue

        steps: list[TaintStep] = []
        touches_diff = False
        for s in raw_steps:
            rel_file = _normalize_repo_relpath(str(s.get("file", "")), repo_path)
            line_no = int(s.get("line", -1))
            if line_no > 0 and diff.is_line_in_diff(rel_file, line_no):
                touches_diff = True
            steps.append(
                TaintStep(
                    file=rel_file,
                    line=line_no,
                    method=str(s.get("method", "<unknown>")),
                    code=str(s.get("code", "")),
                    label=str(s.get("label", "")),
                )
            )

        sink_step = steps[-1]
        raw_sink = str(item.get("sink_name", "")).strip() or _infer_sink_name(
            sink_step.code
        )
        sink_name = raw_sink.rsplit("::", 1)[-1]
        rule = SINK_LOOKUP.get(sink_name)
        category = rule.category if rule else "Tainted Dataflow to Dangerous Sink"
        cwe_hint = rule.cwe_hint if rule else "CWE-20"
        base_risk = rule.base_risk if rule else 0.65
        risk = min(1.0, base_risk + (0.05 if touches_diff else -0.10))

        sig = (sink_step.file, sink_step.line, sink_name)
        seen_signatures.add(sig)

        slices.append(
            TaintSlice(
                slice_id=str(item.get("slice_id", f"slice-{idx}")),
                category=category,
                cwe_hint=cwe_hint,
                source_name=str(item.get("source_code", steps[0].code))[:80],
                sink_name=sink_name or "unknown_sink",
                sink_file=sink_step.file,
                sink_line=sink_step.line,
                sink_method=sink_step.method,
                touches_pr_diff=touches_diff,
                risk_score=round(max(0.0, risk), 3),
                steps=steps,
                enclosing_code=_read_snippet(repo_path, sink_step.file, sink_step.line),
            )
        )

    # Supplement with direct dangerous sink calls added inside PR diff lines even if
    # the source sits in an external library or unmodeled callback.
    for d_idx, ds in enumerate(raw.get("direct_sinks", []), start=1):
        rel_file = _normalize_repo_relpath(str(ds.get("file", "")), repo_path)
        line_no = int(ds.get("line", -1))
        sink_name = str(ds.get("sink_name", "")).rsplit("::", 1)[-1]
        if line_no <= 0 or not diff.is_line_in_diff(rel_file, line_no, margin=3):
            continue
        sig = (rel_file, line_no, sink_name)
        if sig in seen_signatures:
            continue
        seen_signatures.add(sig)

        rule = SINK_LOOKUP.get(sink_name)
        slices.append(
            TaintSlice(
                slice_id=f"direct-sink-{d_idx}",
                category=rule.category if rule else "Dangerous Sink Added in PR",
                cwe_hint=rule.cwe_hint if rule else "CWE-20",
                source_name="<external / parameter — verify with Joern tools>",
                sink_name=sink_name,
                sink_file=rel_file,
                sink_line=line_no,
                sink_method=str(ds.get("method", "<unknown>")),
                touches_pr_diff=True,
                risk_score=round(max(0.4, (rule.base_risk if rule else 0.6) - 0.12), 3),
                steps=[
                    TaintStep(
                        file=rel_file,
                        line=line_no,
                        method=str(ds.get("method", "<unknown>")),
                        code=str(ds.get("code", "")),
                        label="CALL",
                    )
                ],
                enclosing_code=_read_snippet(repo_path, rel_file, line_no),
            )
        )

    return slices


def _infer_sink_name(code: str) -> str:
    for name in SINK_LOOKUP:
        if f"{name}(" in code:
            return name
    return ""
