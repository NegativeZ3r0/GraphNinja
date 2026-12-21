"""Tests for Stage 3 context engineering."""

from __future__ import annotations

from graphninja.context.engineer import build_llm_context, deduplicate_and_rank_slices
from graphninja.models import (
    ChangedFile,
    DiffHunk,
    PRDiffContext,
    TaintSlice,
    TaintStep,
)


def _make_slice(
    slice_id: str, line: int, risk: float, touches_diff: bool
) -> TaintSlice:
    return TaintSlice(
        slice_id=slice_id,
        category="Buffer Overflow",
        cwe_hint="CWE-120",
        source_name="argv[1]",
        sink_name="strcpy",
        sink_file="src/parser.cpp",
        sink_line=line,
        sink_method="parse_packet",
        touches_pr_diff=touches_diff,
        risk_score=risk,
        steps=[
            TaintStep(
                file="src/main.cpp",
                line=13,
                method="main",
                code="parse_packet(argv[1], &header)",
            ),
            TaintStep(
                file="src/parser.cpp",
                line=line,
                method="parse_packet",
                code="strcpy(out->payload, raw_input)",
            ),
        ],
    )


def test_deduplicate_and_rank_prefers_pr_touching_high_risk() -> None:
    slices = [
        _make_slice("s-low", line=12, risk=0.60, touches_diff=False),
        _make_slice("s-dup-higher", line=12, risk=0.95, touches_diff=True),
        _make_slice("s-other", line=20, risk=0.80, touches_diff=True),
    ]
    selected, dropped = deduplicate_and_rank_slices(slices, max_slices=10)
    assert dropped == 0
    assert [s.slice_id for s in selected] == ["s-dup-higher", "s-other"]


def test_build_llm_context_includes_diff_and_slices() -> None:
    diff = PRDiffContext(
        base_sha="111111111111",
        head_sha="222222222222",
        changed_files=[
            ChangedFile(
                path="src/parser.cpp",
                hunks=[
                    DiffHunk(
                        old_start=10,
                        old_count=2,
                        new_start=10,
                        new_count=4,
                        patch_lines=["+strcpy(a, b);"],
                    )
                ],
            )
        ],
    )
    ctx = build_llm_context(
        diff, [_make_slice("s1", line=12, risk=0.95, touches_diff=True)]
    )
    assert "src/parser.cpp" in ctx.prompt_text
    assert "CWE-120" in ctx.prompt_text
    assert len(ctx.selected_slices) == 1


def test_build_llm_context_flags_removed_bounds_check_guard() -> None:
    diff = PRDiffContext(
        base_sha="111111111111",
        head_sha="222222222222",
        changed_files=[
            ChangedFile(
                path="src/session_mgr.c",
                hunks=[
                    DiffHunk(
                        old_start=70,
                        old_count=10,
                        new_start=70,
                        new_count=10,
                        patch_lines=[
                            "-    if (banner_len == 0 || banner_len >= sizeof(safe_banner)) {",
                            "+    if (banner_len == 0) {",
                            "+    memcpy(local_banner, raw_banner, banner_len);",
                        ],
                    )
                ],
            )
        ],
    )
    ctx = build_llm_context(diff, [])
    assert "Removed or Weakened Safety Checks Detected in Diff" in ctx.prompt_text
    assert "sizeof(safe_banner)" in ctx.prompt_text


def test_build_llm_context_flags_cpp_delete_and_removed_clear() -> None:
    diff = PRDiffContext(
        base_sha="111111111111",
        head_sha="222222222222",
        changed_files=[
            ChangedFile(
                path="src/policy_engine.cpp",
                hunks=[
                    DiffHunk(
                        old_start=35,
                        old_count=15,
                        new_start=35,
                        new_count=20,
                        patch_lines=[
                            "-    rule_pool_.clear();",
                            "-    active_cache_.clear();",
                            "+            delete stale;",
                        ],
                    )
                ],
            )
        ],
    )
    ctx = build_llm_context(diff, [])
    assert "Memory Lifecycle & Pointer Ownership Changes" in ctx.prompt_text
    assert "delete stale;" in ctx.prompt_text
    assert "active_cache_.clear();" in ctx.prompt_text
