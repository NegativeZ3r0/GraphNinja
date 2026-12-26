"""FastVulnGNN model architecture and exact MegaVul CPG feature extraction."""

from __future__ import annotations

from graphninja.gnn.features import (
    GraphTensors,
    build_graph_tensors,
    extract_node_feature_vector,
    slice_oversized_graph,
)
from graphninja.gnn.model import (
    TORCH_AVAILABLE,
    expected_fastvulngnn_param_count,
    extract_top_attention_nodes,
    load_fastvulngnn_checkpoint,
    resolve_model_checkpoint,
)

__all__ = [
    "TORCH_AVAILABLE",
    "GraphTensors",
    "build_graph_tensors",
    "expected_fastvulngnn_param_count",
    "extract_node_feature_vector",
    "extract_top_attention_nodes",
    "load_fastvulngnn_checkpoint",
    "resolve_model_checkpoint",
    "slice_oversized_graph",
]
