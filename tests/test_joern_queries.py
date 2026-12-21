"""Tests for CPGQL query construction and Scala string escaping."""

from __future__ import annotations

from graphninja.joern.queries import (
    FILE_END_MARKER,
    FILE_START_MARKER,
    build_call_graph_query,
    build_find_references_query,
    build_inspect_symbol_query,
    build_pr_taint_slice_query,
    escape_scala_string,
)


def test_escape_scala_string_prevents_quote_and_interpolation_breakout() -> None:
    malicious = 'foo"); System.exit(1); // $bar\n'
    escaped = escape_scala_string(malicious)
    assert '\\"' in escaped
    assert "$bar" in escaped
    assert "\\$" not in escaped
    assert "\n" not in escaped


def test_pr_taint_slice_query_includes_changed_files_and_markers() -> None:
    query = build_pr_taint_slice_query(["src/parser.cpp", "src/main.cpp"], max_flows=20)
    assert '"src/parser.cpp"' in query
    assert '"src/main.cpp"' in query
    assert FILE_START_MARKER in query
    assert FILE_END_MARKER in query
    assert "reachableByFlows" in query


def test_call_graph_query_clamps_depth() -> None:
    query = build_call_graph_query("parse_packet", direction="callers", depth=99)
    assert "maxDepth(4)" in query
    assert '"callers"' in query


def test_pr_taint_slice_query_matches_substring_params_and_pr_method_params() -> None:
    query = build_pr_taint_slice_query(["src/session_mgr.c"])
    assert "(?i).*" in query
    assert "prMethodParams" in query
    assert "(?:.*::)?(" in query


def test_pr_taint_slice_query_includes_cpp_delete_operator_sink() -> None:
    query = build_pr_taint_slice_query(["src/policy_engine.cpp"])
    assert r"<operator>\\.delete" in query


def test_inspect_symbol_and_find_references_guard_invalid_regex() -> None:
    inspect_q = build_inspect_symbol_query("operator[]")
    refs_q = build_find_references_query("Foo::bar(int)", trace_to_sink="memcpy(")
    assert "PatternSyntaxException" in inspect_q
    assert "Pattern.quote" in inspect_q
    assert "PatternSyntaxException" in refs_q
    assert "Pattern.quote" in refs_q
