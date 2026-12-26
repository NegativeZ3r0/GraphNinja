"""Tests for Stage 3 context engineering with FastVulnGNN candidates."""

from __future__ import annotations

from graphninja.context.engineer import build_llm_context
from graphninja.models import (
    AttentionNode,
    ChangedFile,
    DiffHunk,
    GNNCandidate,
    PRDiffContext,
)


def _make_candidate(
    candidate_id: str,
    function_name: str,
    vuln_prob: float,
) -> GNNCandidate:
    return GNNCandidate(
        candidate_id=candidate_id,
        file_path="src/parser.cpp",
        function_name=function_name,
        full_name=f"parser::{function_name}",
        start_line=10,
        end_line=24,
        vuln_prob=vuln_prob,
        num_nodes=42,
        num_edges=88,
        reaching_def_edges=12,
        top_attention_nodes=[
            AttentionNode(
                node_id=101,
                label="CALL",
                line_number=15,
                code="strcpy(out->payload, raw_input)",
                weight=0.4125,
            )
        ],
        source_code="  15:     strcpy(out->payload, raw_input);",
    )


def test_build_llm_context_includes_diff_and_gnn_candidates() -> None:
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
        diff=diff,
        candidates=[_make_candidate("gnn-1", "parse_packet", 0.8732)],
        total_extracted=3,
        gnn_threshold=0.50,
    )
    assert "src/parser.cpp" in ctx.prompt_text
    assert "0.8732" in ctx.prompt_text
    assert "parse_packet" in ctx.prompt_text
    assert "strcpy(out->payload, raw_input)" in ctx.prompt_text
    assert len(ctx.selected_candidates) == 1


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
