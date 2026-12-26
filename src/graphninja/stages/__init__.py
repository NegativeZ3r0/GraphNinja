"""Pipeline stages 1-3: diff-scoped Joern v2.0.x CPG build, intra-procedural export, and FastVulnGNN ranking."""

from graphninja.stages.cpg_builder import build_diff_scoped_cpg, resolve_joern_binary
from graphninja.stages.gnn_ranker import FastVulnGNNRanker, GNNRankingOutcome
from graphninja.stages.intra_cpg_extractor import (
    extract_intra_function_cpgs,
    load_exported_intra_cpgs,
)

__all__ = [
    "FastVulnGNNRanker",
    "GNNRankingOutcome",
    "build_diff_scoped_cpg",
    "extract_intra_function_cpgs",
    "load_exported_intra_cpgs",
    "resolve_joern_binary",
]
