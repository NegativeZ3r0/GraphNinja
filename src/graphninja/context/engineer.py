"""Stage 3: Context engineering — package FastVulnGNN-ranked intra-procedural CPGs for Gemini."""

from __future__ import annotations

import re

from graphninja.models import EngineeredContext, GNNCandidate, PRDiffContext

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


def _format_candidate(cand: GNNCandidate) -> str:
    lines = [
        f"### [{cand.candidate_id}] `{cand.function_name}` — `{cand.file_path}:{cand.start_line}-{cand.end_line}`",
        (
            f"- **FastVulnGNN Vulnerability Probability**: `{cand.vuln_prob:.4f}` | "
            f"**CPG Size**: `{cand.num_nodes}` nodes, `{cand.num_edges}` edges, "
            f"`{cand.reaching_def_edges}` REACHING_DEF edges"
            + (" (sliced)" if cand.was_sliced or cand.was_truncated else "")
        ),
    ]
    if cand.top_attention_nodes:
        lines.append("- **Top FastVulnGNN Attention-Weighted CPG Nodes**:")
        for node in cand.top_attention_nodes[:8]:
            loc = f"L{node.line_number}" if node.line_number is not None else "L?"
            snippet = node.code.replace("\n", " ")[:120]
            lines.append(
                f"  - `{loc}` [{node.label}] (weight={node.weight:.4f}): `{snippet}`"
            )

    if cand.taint_paths:
        lines.append("- **Intra-Procedural Dataflow / Taint Paths (Joern v2.0.x)**:")
        for path_idx, path in enumerate(cand.taint_paths[:4], start=1):
            chain = " -> ".join(
                f"L{step.get('lineNumber', '?')}:{str(step.get('code', ''))[:60]}"
                for step in path
            )
            lines.append(f"  {path_idx}. `{chain}`")

    if cand.source_code:
        lines.append("- **Function Source**:")
        lines.append("```cpp")
        lines.append(cand.source_code)
        lines.append("```")

    return "\n".join(lines)


def build_llm_context(
    diff: PRDiffContext,
    candidates: list[GNNCandidate],
    total_extracted: int = 0,
    gnn_threshold: float = 0.50,
    dropped_candidates: int = 0,
    max_context_chars: int = 90_000,
) -> EngineeredContext:
    """Assemble a token-budgeted security review prompt from FastVulnGNN-ranked functions."""
    pr_summary = (
        f"Base `{diff.base_sha[:12]}` -> Head `{diff.head_sha[:12]}` | "
        f"{len(diff.changed_files)} changed C/C++ file(s) | "
        f"{total_extracted} intra-procedural CPG(s) scored by FastVulnGNN (threshold={gnn_threshold:.2f}) | "
        f"{len(candidates)} top candidate(s) prioritized ({dropped_candidates} lower-ranked omitted)."
    )

    diff_budget = int(max_context_chars * 0.30)
    cand_budget = max_context_chars - diff_budget - 1_500

    removed_guards = extract_removed_guard_alerts(diff)
    lifecycle_alerts = extract_memory_lifecycle_alerts(diff)
    sections: list[str] = [
        "# GraphNinja v0.2.0 (Experimental) — FastVulnGNN + Intra-Procedural CPG Security Review",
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
            "## FastVulnGNN-Ranked Intra-Procedural Function CPG Candidates",
        ]
    )

    used_chars = 0
    included: list[GNNCandidate] = []
    total_dropped = dropped_candidates
    for cand in candidates:
        rendered = _format_candidate(cand)
        if used_chars + len(rendered) > cand_budget and included:
            total_dropped += 1
            continue
        sections.append("")
        sections.append(rendered)
        used_chars += len(rendered)
        included.append(cand)

    sections.extend(
        [
            "",
            "## Review Instructions",
            "1. Prioritize the highest-ranked FastVulnGNN candidates and their attention-highlighted lines.",
            "2. Use `inspect_symbol`, `find_references`, or `read_file` (batching independent calls in parallel) "
            "to verify callers, struct buffer sizes, and bounds/null guards before confirming a vulnerability.",
            "3. Ignore false positives where existing checks already handle the edge case safely.",
            "4. For each confirmed safety issue, cite the CWE ID, include the matching `related_candidate_ids`, "
            "and provide a drop-in C/C++ `suggested_patch` replacing `start_line..end_line` cleanly.",
        ]
    )

    return EngineeredContext(
        pr_summary=pr_summary,
        selected_candidates=included,
        dropped_candidate_count=total_dropped,
        prompt_text="\n".join(sections),
    )
