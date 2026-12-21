"""Stage 3: Context engineering — deduplicate, rank, and budget CPG taint slices for Gemini."""

from __future__ import annotations

import re

from graphninja.models import EngineeredContext, PRDiffContext, TaintSlice

_GUARD_REMOVAL_RE = re.compile(
    r"\b(sizeof|NULL|nullptr|OVERFLOW|max|min|cap|capacity|limit|bound|bounds|len|length|size)\b"
    r"|(>=|<=|!=|==|<|>)",
    re.IGNORECASE,
)


def extract_removed_guard_alerts(diff: PRDiffContext) -> list[str]:
    """Flag deleted conditional/bounds-check lines in PR hunks that may indicate weakened guards."""
    alerts: list[str] = []
    for cf in diff.changed_files:
        for hunk in cf.hunks:
            for line in hunk.patch_lines:
                if not line.startswith("-") or line.startswith("---"):
                    continue
                code = line[1:].strip()
                if not code or code.startswith(("//", "/*", "*")):
                    continue
                if (
                    "if" in code
                    or "return" in code
                    or "assert" in code
                    or "sizeof" in code
                ) and _GUARD_REMOVAL_RE.search(code):
                    alerts.append(
                        f"- `{cf.path}` (around line {hunk.new_start}): removed check `{code[:140]}`"
                    )
    return alerts


_LIFECYCLE_ADD_RE = re.compile(
    r"\b(delete\s*\[?\]?\s+[A-Za-z_]|free\s*\(|realloc\s*\()"
)
_LIFECYCLE_DEL_RE = re.compile(r"\.(clear|erase|reset)\s*\(")


def extract_memory_lifecycle_alerts(diff: PRDiffContext) -> list[str]:
    """Flag added raw deallocations (`delete`/`free`) or removed container `.clear()`/`.erase()` calls."""
    alerts: list[str] = []
    for cf in diff.changed_files:
        for hunk in cf.hunks:
            for line in hunk.patch_lines:
                if line.startswith("+") and not line.startswith("+++"):
                    code = line[1:].strip()
                    if (
                        code
                        and not code.startswith(("//", "/*", "*"))
                        and _LIFECYCLE_ADD_RE.search(code)
                    ):
                        alerts.append(
                            f"- `{cf.path}` (around line {hunk.new_start}): added deallocation `{code[:140]}` "
                            "— verify all containers/maps/pools erase or update this pointer on every branch (CWE-416/CWE-415)"
                        )
                elif line.startswith("-") and not line.startswith("---"):
                    code = line[1:].strip()
                    if (
                        code
                        and not code.startswith(("//", "/*", "*"))
                        and _LIFECYCLE_DEL_RE.search(code)
                    ):
                        alerts.append(
                            f"- `{cf.path}` (around line {hunk.new_start}): removed container cleanup `{code[:140]}` "
                            "— verify no stale/dangling raw pointers remain"
                        )
    return alerts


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
        if cf.status == "deleted":
            continue
        header = f"\n### `{cf.path}` ({cf.status})"
        if used + len(header) > char_budget:
            parts.append(
                "\n... (remaining diff hunks truncated; use `read_file` to inspect)"
            )
            break
        parts.append(header)
        used += len(header)
        for hunk in cf.hunks:
            block = "\n```diff\n" + "\n".join(hunk.patch_lines) + "\n```"
            if used + len(block) > char_budget:
                parts.append("\n... (hunk truncated; use `read_file` to inspect)")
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

    removed_guards = extract_removed_guard_alerts(diff)
    lifecycle_alerts = extract_memory_lifecycle_alerts(diff)
    sections: list[str] = [
        "# GraphNinja C/C++ Security Review Context",
        pr_summary,
    ]
    if removed_guards:
        sections.extend(
            [
                "",
                "## Removed or Weakened Safety Checks Detected in Diff (High Priority)",
                "Inspect these removed bounds/null/overflow checks first—removing a guard before a "
                "buffer write (`memcpy`, `strcpy`, indexing) or allocation is a primary regression pattern:",
                *removed_guards[:20],
            ]
        )
    if lifecycle_alerts:
        sections.extend(
            [
                "",
                "## Memory Lifecycle & Pointer Ownership Changes Detected in Diff (High Priority)",
                "Inspect these raw deallocations and container-cleanup changes first for Use-After-Free "
                "(CWE-416) and Double-Free (CWE-415) across conditional branches and destructors:",
                *lifecycle_alerts[:20],
            ]
        )
    sections.extend(
        [
            "",
            _format_diff_section(diff, char_budget=diff_budget),
            "",
            "## Joern Inter-Procedural Taint Slices",
        ]
    )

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
            "and use `inspect_symbol`, `find_references`, or `read_file` (batching calls in parallel) if any unsafe pattern is visible."
        )

    sections.extend(
        [
            "",
            "## Review Instructions",
            "1. Verify each candidate slice using `inspect_symbol` (definition, callers, struct sizes, and guards) "
            "or `find_references` (cross-file uses & dataflow), batching independent calls in one turn.",
            "2. Ignore false positives where bounds checks, length limits, or input validation already guard the call.",
            "3. For each confirmed safety issue, explain the missing check, cite the CWE ID, and provide "
            "and a drop-in C/C++ `suggested_patch` replacing `start_line..end_line` cleanly.",
        ]
    )

    return EngineeredContext(
        pr_summary=pr_summary,
        selected_slices=included_slices,
        dropped_slice_count=dropped,
        prompt_text="\n".join(sections),
    )
