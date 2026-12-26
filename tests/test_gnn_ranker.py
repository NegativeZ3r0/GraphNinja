"""Tests for FastVulnGNN feature alignment, architecture, and Stage 3 ranking."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
import torch

from graphninja.config import (
    EDGE_FEAT_DIM,
    EDGE_TYPES,
    MAX_GRAPH_NODES,
    NODE_FEAT_DIM,
    NODE_TYPES,
    NUM_EDGE_TYPES,
    NUM_NODE_TYPES,
    SYMMETRIC_EDGE_TYPES,
    UNKNOWN_NODE_TYPE_IDX,
    GraphNinjaSettings,
)
from graphninja.gnn.features import build_graph_tensors, extract_node_feature_vector
from graphninja.gnn.model import (
    FastVulnGNN,
    expected_fastvulngnn_param_count,
    extract_top_attention_nodes,
)
from graphninja.models import PRDiffContext
from graphninja.stages.gnn_ranker import FastVulnGNNRanker
from graphninja.stages.intra_cpg_extractor import load_exported_intra_cpgs

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "sample_cpgs"


def test_vocabularies_exact_sizes_and_unknown_index() -> None:
    assert NUM_NODE_TYPES == 33
    assert len(NODE_TYPES) == 33
    assert NODE_TYPES[32] == "UNKNOWN"
    assert UNKNOWN_NODE_TYPE_IDX == 32
    assert NODE_FEAT_DIM == 38

    assert NUM_EDGE_TYPES == 21
    assert len(EDGE_TYPES) == 21
    assert EDGE_FEAT_DIM == 21
    assert (
        frozenset({"ALIAS_OF", "PARAMETER_LINK", "REF", "BINDS", "BINDS_TO"})
        == SYMMETRIC_EDGE_TYPES
    )


def test_exact_38_dim_node_features() -> None:
    node = {
        "id": 1,
        "_label": "CALL",
        "code": "strcpy(  buf,\n\t input  )",
        "lineNumber": 250,
        "typeFullName": "char*",
        "isExternal": True,
        "argumentIndex": 2,
    }
    vec = extract_node_feature_vector(node)
    assert vec.shape == (38,)
    assert vec.dtype == np.float32
    assert vec[2] == 1.0
    assert float(vec[:33].sum()) == pytest.approx(1.0)
    assert float(vec[33]) == pytest.approx(len("strcpy( buf, input )") / 500.0)
    assert float(vec[34]) == pytest.approx(250.0 / 5000.0)
    assert float(vec[35]) == 1.0
    assert float(vec[36]) == 1.0
    assert float(vec[37]) == pytest.approx(0.2)


def test_21_dim_edges_and_symmetric_reverse_edges() -> None:
    cpg = {
        "nodes": [
            {"id": 10, "_label": "METHOD", "code": "f", "lineNumber": 1},
            {"id": 11, "_label": "IDENTIFIER", "code": "a", "lineNumber": 2},
            {"id": 12, "_label": "LOCAL", "code": "int a", "lineNumber": 2},
        ],
        "edges": [
            {"inNode": 10, "outNode": 11, "etype": "AST"},
            {"inNode": 11, "outNode": 12, "etype": "REF"},
            {"inNode": 11, "outNode": 11, "etype": "REF"},
            {"inNode": 10, "outNode": 12, "etype": "UNKNOWN_EDGE_TYPE"},
        ],
    }
    tensors = build_graph_tensors(cpg, add_reverse_edges=True)
    assert tensors is not None
    assert tensors.x.shape == (3, 38)
    assert tensors.edge_index.shape == (2, 4)
    assert tensors.edge_attr.shape == (4, 21)
    assert np.allclose(tensors.edge_attr.sum(axis=1), 1.0)


def test_node_count_bounds_skip_small_and_slice_oversized() -> None:
    tiny = {
        "nodes": [{"id": 1, "_label": "METHOD"}, {"id": 2, "_label": "BLOCK"}],
        "edges": [],
    }
    assert build_graph_tensors(tiny) is None

    nodes = [
        {"id": i, "_label": "IDENTIFIER", "code": f"v{i}", "lineNumber": (i % 50) + 1}
        for i in range(2150)
    ]
    nodes[0]["_label"] = "METHOD"
    edges = [{"inNode": i, "outNode": i + 1, "etype": "CFG"} for i in range(2149)]
    tensors = build_graph_tensors({"nodes": nodes, "edges": edges}, modified_lines={12})
    assert tensors is not None
    assert tensors.was_truncated is True
    assert tensors.num_nodes <= MAX_GRAPH_NODES


def test_top_attention_deduplicates_by_line_number() -> None:
    meta = [
        {"id": 1, "_label": "CALL", "lineNumber": 13, "code": "strcpy(buf, input)"},
        {"id": 2, "_label": "IDENTIFIER", "lineNumber": 13, "code": "input"},
        {"id": 3, "_label": "LOCAL", "lineNumber": 9, "code": "char buf[64]"},
    ]
    top = extract_top_attention_nodes([0.6, 0.3, 0.1], meta, top_k=5)
    assert [n.line_number for n in top] == [13, 9]


def test_fastvulngnn_param_count_and_batched_ranking_on_sample_cpgs(
    tmp_path: Path,
) -> None:
    torch.manual_seed(42)
    model = FastVulnGNN(node_feat=38, edge_feat=21, hidden=64, layers=3, dropout=0.3)
    model.eval()
    assert model.count_parameters() == expected_fastvulngnn_param_count() == 69315

    diff = PRDiffContext(base_sha="aaa", head_sha="bbb", changed_files=[])
    functions = load_exported_intra_cpgs(
        cpg_dir=FIXTURES_DIR,
        source_root=tmp_path,
        diff=diff,
    )
    assert len(functions) == 2

    settings = GraphNinjaSettings(
        repo_path=tmp_path,
        gnn_threshold=0.0,
        max_candidates=10,
        dry_run=True,
    )
    ranker = FastVulnGNNRanker(settings=settings, model=model, add_reverse_edges=True)
    outcome = ranker.rank_and_filter(functions)

    assert len(outcome.all_scored) == 2
    assert len(outcome.selected) == 2
    assert outcome.all_scored[0].vuln_prob >= outcome.all_scored[1].vuln_prob
    assert outcome.all_scored[0].candidate_id == "gnn-1"
    assert outcome.all_scored[0].top_attention_nodes
