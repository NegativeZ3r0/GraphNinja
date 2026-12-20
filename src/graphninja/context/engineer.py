"""Stage 3: Context engineering — deduplicate, rank, and budget CPG taint slices for Gemini."""

from __future__ import annotations

from graphninja.models import EngineeredContext, PRDiffContext, TaintSlice


def deduplicate_and_rank_slices(
    slices: list[TaintSlice],
    max_slices: int = 25,
) -> tuple[list[TaintSlice], int]:
    """Deduplicate slices targeting the same sink site and prioritize PR-touching high-risk flows."""
    best_by_sink: dict[tuple[str, int, str], TaintSlice] = {}
    for sl in slices:
        key = (sl.sink_file, sl.sink_line, sl.sink_name)
        existing = best_by_sink.get(key)
        if existing is None or (sl.touches_pr_diff, sl.risk_score, len(sl.steps)) > (
            existing.touches_pr_diff,
            existing.risk_score,
            len(existing.steps),
        ):
            best_by_sink[key] = sl

    ranked = sorted(
        best_by_sink.values(),
        key=lambda s: (s.touches_pr_diff, s.risk_score, len(s.steps)),
        reverse=True,
    )
    selected = ranked[:max_slices]
    dropped = max(0, len(ranked) - len(selected))
    return selected, dropped


def _format_diff_section(diff: PRDiffContext, char_budget: int) -> str:
    parts: list[str] = ["## Pull Request C/C++ Diff Hunks"]
    used = len(parts[0])
    for cf in diff.changed_files:
        header = f"\n### `{cf.path}` ({cf.status})"
        if used + len(header) > char_budget:
            parts.append("\n... (remaining diff hunks truncated; use `repo_read_lines` to inspect)")
            break
        parts.append(header)
        used += len(header)
        for hunk in cf.hunks:
            block = "\n```diff\n" + "\n".join(hunk.patch_lines) + "\n```"
            if used + len(block) > char_budget:
                parts.append("\n... (hunk truncated; use `repo_read_lines` to inspect)")
                return "\n".join(parts)
            parts.append(block)
            used += len(block)
    return "\n".join(parts)


def _format_slice(sl: TaintSlice) -> str:
    lines = [
        f"### [{sl.slice_id}] {sl.category} ({sl.cwe_hint})",
        f"- **Sink**: `{sl.sink_name}` at `{sl.sink_file}:{sl.sink_line}` in `{sl.sink_method}`",
        f"- **Source**: `{sl.source_name}`",
        f"- **Touches PR diff**: `{sl.touches_pr_diff}` | **Heuristic risk**: `{sl.risk_score:.2f}`",
        "- **Inter-procedural dataflow trace**:",
    ]
    for step_idx, step in enumerate(sl.steps, start=1):
        lines.append(
            f"  {step_idx}. `{step.file}:{step.line}` (`{step.method}`) — `{step.code}`"
        )
    if sl.enclosing_code:
        lines.append("- **Code around sink**:")
        lines.append("```cpp")
        lines.append(sl.enclosing_code)
        lines.append("```")
    return "\n".join(lines)


def build_llm_context(
    diff: PRDiffContext,
    slices: list[TaintSlice],
    max_slices: int = 25,
    max_context_chars: int = 90_000,
) -> EngineeredContext:
    """Assemble a high-signal, token-budgeted security review prompt for Gemini."""
    selected, dropped = deduplicate_and_rank_slices(slices, max_slices=max_slices)
    pr_summary = (
        f"Base `{diff.base_sha[:12]}` -> Head `{diff.head_sha[:12]}` | "
        f"{len(diff.changed_files)} changed C/C++ file(s) | "
        f"{len(selected)} taint slice(s) prioritized ({dropped} lower-priority slice(s) omitted)."
    )

    diff_budget = int(max_context_chars * 0.35)
    slices_budget = max_context_chars - diff_budget - 1_500

    sections: list[str] = [
        "# GraphNinja C/C++ Security Review Context",
        pr_summary,
        "",
        _format_diff_section(diff, char_budget=diff_budget),
        "",
        "## Joern Inter-Procedural Taint Slices",
    ]

    used_slice_chars = 0
    included_slices: list[TaintSlice] = []
    for sl in selected:
        rendered = _format_slice(sl)
        if used_slice_chars + len(rendered) > slices_budget and included_slices:
            dropped += 1
            continue
        sections.append("")
        sections.append(rendered)
        used_slice_chars += len(rendered)
        included_slices.append(sl)

    if not included_slices:
        sections.append(
            "\nNo automatic source-to-sink taint slices matched. Inspect the PR diff hunks above "
            "and use the Joern CPG tools (`joern_get_call_graph`, `joern_get_method_source`, "
            "`joern_get_type_definition`, `joern_trace_dataflow`) if any unsafe pattern is visible."
        )

    sections.extend(
        [
            "",
            "## Review Instructions",
            "1. Verify each candidate slice before reporting it: use Joern tools to inspect callers, "
            "struct/buffer sizes (`joern_get_type_definition`), and branch guards (`joern_get_control_structures`).",
            "2. Discard false positives where bounds checks, length limits, or sanitization prevent exploitation.",
            "3. For every confirmed vulnerability, provide a precise root-cause explanation, CWE ID, "
            "and a drop-in C/C++ `suggested_patch` replacing `start_line..end_line` cleanly.",
        ]
    )

    return EngineeredContext(
        pr_summary=pr_summary,
        selected_slices=included_slices,
        dropped_slice_count=dropped,
        prompt_text="\n".join(sections),
    )
