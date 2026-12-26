"""Stage 3: FastVulnGNN filtering and ranking over intra-procedural function CPGs."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from graphninja.config import GraphNinjaSettings
from graphninja.gnn.features import GraphTensors, build_graph_tensors
from graphninja.gnn.model import (
    TORCH_AVAILABLE,
    extract_top_attention_nodes,
    load_fastvulngnn_checkpoint,
    resolve_model_checkpoint,
)
from graphninja.models import GNNCandidate, GNNFunctionScore, IntraFunctionCPG

if TORCH_AVAILABLE:
    import torch
    import torch.nn.functional as F


@dataclass
class GNNRankingOutcome:
    """Output of Stage 3 FastVulnGNN scoring, filtering, and ranking."""

    all_scored: list[GNNCandidate]
    flagged: list[GNNCandidate]
    selected: list[GNNCandidate]
    dropped_count: int
    scores_summary: list[GNNFunctionScore]


def _batch_tensors(
    chunk: Sequence[tuple[IntraFunctionCPG, GraphTensors]],
) -> tuple[Any, Any, Any, Any]:
    """Collate a list of GraphTensors into a single batched PyTorch graph without PyG."""
    x_list: list[Any] = []
    edge_idx_list: list[Any] = []
    edge_attr_list: list[Any] = []
    batch_list: list[Any] = []

    node_offset = 0
    for graph_idx, (_, tensors) in enumerate(chunk):
        n = tensors.num_nodes
        x_list.append(torch.from_numpy(tensors.x))
        if tensors.num_edges > 0:
            edge_idx_list.append(torch.from_numpy(tensors.edge_index) + node_offset)
            edge_attr_list.append(torch.from_numpy(tensors.edge_attr))
        batch_list.append(torch.full((n,), graph_idx, dtype=torch.long))
        node_offset += n

    x_cat = torch.cat(x_list, dim=0)
    batch_cat = torch.cat(batch_list, dim=0)
    if edge_idx_list:
        edge_index_cat = torch.cat(edge_idx_list, dim=1)
        edge_attr_cat = torch.cat(edge_attr_list, dim=0)
    else:
        edge_index_cat = torch.zeros((2, 0), dtype=torch.long)
        edge_attr_cat = torch.zeros((0, 21), dtype=torch.float32)

    return x_cat, edge_index_cat, edge_attr_cat, batch_cat


class FastVulnGNNRanker:
    """CPU-only FastVulnGNN filter & ranker for Stage 3 intra-procedural CPGs."""

    def __init__(
        self,
        settings: GraphNinjaSettings,
        model: Any | None = None,
        add_reverse_edges: bool = True,
    ) -> None:
        self._settings = settings
        if model is not None:
            self._model = model
            self._add_reverse_edges = add_reverse_edges
        else:
            ckpt_path = resolve_model_checkpoint(settings)
            self._model, self._add_reverse_edges = load_fastvulngnn_checkpoint(
                ckpt_path
            )

    def rank_and_filter(
        self,
        functions: Sequence[IntraFunctionCPG],
    ) -> GNNRankingOutcome:
        """Score all intra-procedural function CPGs, filter by threshold, and rank descending."""
        prepared: list[tuple[IntraFunctionCPG, GraphTensors]] = []
        for fn in functions:
            tensors = build_graph_tensors(
                fn.cpg_json,
                add_reverse_edges=self._add_reverse_edges,
                max_nodes=self._settings.max_graph_nodes,
                modified_lines=set(fn.modified_lines) if fn.modified_lines else None,
            )
            if tensors is None:
                continue
            prepared.append((fn, tensors))

        if not prepared:
            return GNNRankingOutcome(
                all_scored=[],
                flagged=[],
                selected=[],
                dropped_count=0,
                scores_summary=[],
            )

        if not TORCH_AVAILABLE:
            raise RuntimeError(
                "PyTorch is required for FastVulnGNN inference. Install dependencies via `uv sync`."
            )

        scored: list[GNNCandidate] = []
        batch_size = max(1, self._settings.gnn_batch_size)
        with torch.no_grad():
            for start in range(0, len(prepared), batch_size):
                chunk = prepared[start : start + batch_size]
                x_b, edge_index_b, edge_attr_b, batch_b = _batch_tensors(chunk)
                logits, att_weights = self._model(
                    x_b,
                    edge_index_b,
                    edge_attr_b,
                    batch_b,
                    return_attention=True,
                )
                probs: list[float] = F.softmax(logits, dim=-1)[:, 1].cpu().tolist()
                att_all: list[float] = att_weights.cpu().tolist()

                offset = 0
                for idx, (fn, tensors) in enumerate(chunk):
                    n_nodes = tensors.num_nodes
                    fn_att = att_all[offset : offset + n_nodes]
                    offset += n_nodes
                    scored.append(
                        GNNCandidate(
                            candidate_id="",
                            file_path=fn.file_path,
                            function_name=fn.function_name,
                            full_name=fn.full_name,
                            start_line=fn.start_line,
                            end_line=fn.end_line,
                            vuln_prob=round(float(probs[idx]), 4),
                            num_nodes=n_nodes,
                            num_edges=tensors.num_edges,
                            was_sliced=fn.was_sliced,
                            was_truncated=tensors.was_truncated,
                            reaching_def_edges=fn.reaching_def_edges,
                            top_attention_nodes=extract_top_attention_nodes(
                                fn_att,
                                tensors.node_meta,
                                top_k=self._settings.gnn_top_k_attention,
                            ),
                            taint_paths=fn.taint_paths,
                            source_code=fn.source_code,
                            diff_snippet=fn.diff_snippet,
                            modified_lines=fn.modified_lines,
                            is_mock_score=False,
                        )
                    )

        scored.sort(key=lambda c: (c.vuln_prob, c.num_nodes), reverse=True)
        for rank_idx, cand in enumerate(scored, start=1):
            cand.candidate_id = f"gnn-{rank_idx}"

        threshold = self._settings.gnn_threshold
        flagged = [c for c in scored if c.vuln_prob >= threshold]
        selected = flagged[: self._settings.max_candidates]
        dropped = max(0, len(flagged) - len(selected))

        scores_summary = [
            GNNFunctionScore(
                file_path=c.file_path,
                function_name=c.function_name,
                start_line=c.start_line,
                end_line=c.end_line,
                vuln_prob=c.vuln_prob,
                num_nodes=c.num_nodes,
                num_edges=c.num_edges,
                flagged=c.vuln_prob >= threshold,
                was_sliced=c.was_sliced,
            )
            for c in scored
        ]

        return GNNRankingOutcome(
            all_scored=scored,
            flagged=flagged,
            selected=selected,
            dropped_count=dropped,
            scores_summary=scores_summary,
        )
