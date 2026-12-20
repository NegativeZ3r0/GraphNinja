"""Tests for CPGQL query construction and Scala string escaping."""

from __future__ import annotations

from graphninja.joern.queries import (
    JSON_END_MARKER,
    JSON_START_MARKER,
    build_call_graph_query,
    build_pr_taint_slice_query,
    escape_scala_string,
)


def test_escape_scala_string_prevents_quote_and_interpolation_breakout() -> None:
    malicious = 'foo"); System.exit(1); // $bar\n'
    escaped = escape_scala_string(malicious)
    assert '\\"' in escaped
    assert "\\$bar" in escaped
    assert "\n" not in escaped


def test_pr_taint_slice_query_includes_changed_files_and_markers() -> None:
    query = build_pr_taint_slice_query(["src/parser.cpp", "src/main.cpp"], max_flows=20)
    assert '"src/parser.cpp"' in query
    assert '"src/main.cpp"' in query
    assert JSON_START_MARKER in query
    assert JSON_END_MARKER in query
    assert "reachableByFlows" in query


def test_call_graph_query_clamps_depth() -> None:
    query = build_call_graph_query("parse_packet", direction="callers", depth=99)
    assert "maxDepth(4)" in query
    assert '"callers"' in query
