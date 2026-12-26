"""Pure-PyTorch CPU-only FastVulnGNN architecture, checkpoint loader, and attention extractor.

Architecture matches https://github.com/NegativeZ3r0/FYP-model and checkpoint weights at
https://huggingface.co/PositiveZ3r0/FastVulnGNN (69,315 parameters, pure PyTorch ops with
no torch-scatter or torch-geometric C++ extension dependencies).
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx

from graphninja.config import EDGE_FEAT_DIM, NODE_FEAT_DIM, GraphNinjaSettings
from graphninja.models import AttentionNode

try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F

    TORCH_AVAILABLE = True
except ImportError:  # pragma: no cover
    torch = None  # type: ignore[assignment]
    nn = None  # type: ignore[assignment]
    F = None  # type: ignore[assignment]
    TORCH_AVAILABLE = False


def expected_fastvulngnn_param_count(
    node_feat: int = NODE_FEAT_DIM,
    edge_feat: int = EDGE_FEAT_DIM,
    hidden: int = 64,
    layers: int = 3,
    num_classes: int = 2,
) -> int:
    """Compute exact trainable parameter count of the FastVulnGNN layer spec (69,315)."""
    input_proj = node_feat * hidden + hidden
    per_conv = (
        (2 * hidden + edge_feat) * hidden
        + hidden
        + hidden * hidden
        + hidden
        + hidden * hidden
        + hidden
        + 2 * hidden  # BatchNorm1d weight + bias
    )
    att_gate = hidden * 1 + 1
    classifier = (
        (3 * hidden) * hidden
        + hidden
        + 2 * hidden  # BatchNorm1d weight + bias
        + hidden * num_classes
        + num_classes
    )
    return input_proj + layers * per_conv + att_gate + classifier


if TORCH_AVAILABLE:

    def _segment_mean_pool(
        h: torch.Tensor, batch: torch.Tensor, num_graphs: int
    ) -> torch.Tensor:
        out = torch.zeros(num_graphs, h.size(1), dtype=h.dtype, device=h.device)
        out.index_add_(0, batch, h)
        counts = torch.zeros(num_graphs, dtype=h.dtype, device=h.device)
        counts.index_add_(
            0, batch, torch.ones(batch.size(0), dtype=h.dtype, device=h.device)
        )
        return out / counts.clamp(min=1.0).unsqueeze(-1)

    def _segment_max_pool(
        h: torch.Tensor, batch: torch.Tensor, num_graphs: int
    ) -> torch.Tensor:
        out = torch.full(
            (num_graphs, h.size(1)),
            float("-inf"),
            dtype=h.dtype,
            device=h.device,
        )
        idx = batch.unsqueeze(-1).expand_as(h)
        out.scatter_reduce_(0, idx, h, reduce="amax", include_self=False)
        return torch.where(torch.isfinite(out), out, torch.zeros_like(out))

    def _segment_softmax(
        logits: torch.Tensor, batch: torch.Tensor, num_graphs: int
    ) -> torch.Tensor:
        max_per_graph = _segment_max_pool(logits, batch, num_graphs)
        shifted = logits - max_per_graph[batch]
        exp_scores = torch.exp(shifted)
        sum_per_graph = torch.zeros(
            num_graphs, logits.size(1), dtype=logits.dtype, device=logits.device
        )
        sum_per_graph.index_add_(0, batch, exp_scores)
        return exp_scores / sum_per_graph[batch].clamp(min=1e-12)

    class EdgeConditionedConv(nn.Module):
        """Edge-conditioned message passing layer using native `index_add_`."""

        def __init__(
            self, in_dim: int = 64, out_dim: int = 64, edge_dim: int = 21
        ) -> None:
            super().__init__()
            self.in_dim = in_dim
            self.out_dim = out_dim
            self.edge_dim = edge_dim
            self.msg_mlp = nn.Sequential(
                nn.Linear(2 * in_dim + edge_dim, out_dim),
                nn.ReLU(),
                nn.Linear(out_dim, out_dim),
            )
            self.node_mlp = nn.Linear(in_dim, out_dim)
            self.bn = nn.BatchNorm1d(out_dim)

        def forward(
            self,
            x: torch.Tensor,
            edge_index: torch.Tensor,
            edge_attr: torch.Tensor,
        ) -> torch.Tensor:
            num_nodes = x.size(0)
            agg = torch.zeros(num_nodes, self.out_dim, dtype=x.dtype, device=x.device)
            if edge_index.numel() > 0:
                src, dst = edge_index[0], edge_index[1]
                msg_in = torch.cat([x[src], x[dst], edge_attr], dim=-1)
                msgs = self.msg_mlp(msg_in)
                agg.index_add_(0, dst, msgs)
            out: torch.Tensor = self.bn(F.relu(self.node_mlp(x) + agg))
            if self.in_dim == self.out_dim:
                return out + x
            return out

    class FastVulnGNN(nn.Module):
        """Lightweight Edge-Conditioned GNN with multi-scale (mean + max + attention) readout."""

        def __init__(
            self,
            node_feat: int = NODE_FEAT_DIM,
            edge_feat: int = EDGE_FEAT_DIM,
            hidden: int = 64,
            layers: int = 3,
            dropout: float = 0.3,
        ) -> None:
            super().__init__()
            self.node_feat = node_feat
            self.edge_feat = edge_feat
            self.hidden = hidden
            self.layers = layers
            self.dropout = dropout

            self.input_proj = nn.Linear(node_feat, hidden)
            self.convs = nn.ModuleList(
                [
                    EdgeConditionedConv(
                        in_dim=hidden, out_dim=hidden, edge_dim=edge_feat
                    )
                    for _ in range(layers)
                ]
            )
            self.att_gate = nn.Linear(hidden, 1)
            self.classifier = nn.Sequential(
                nn.Linear(3 * hidden, hidden),
                nn.BatchNorm1d(hidden),
                nn.ReLU(),
                nn.Dropout(dropout),
                nn.Linear(hidden, 2),
            )

        def count_parameters(self) -> int:
            return sum(p.numel() for p in self.parameters() if p.requires_grad)

        def forward(
            self,
            x: torch.Tensor,
            edge_index: torch.Tensor,
            edge_attr: torch.Tensor,
            batch: torch.Tensor | None = None,
            return_attention: bool = False,
        ) -> Any:
            if batch is None:
                batch = torch.zeros(x.size(0), dtype=torch.long, device=x.device)

            h = self.input_proj(x)
            for conv in self.convs:
                h = conv(h, edge_index, edge_attr)

            num_graphs = int(batch.max().item()) + 1 if batch.numel() > 0 else 0
            mean_pool = _segment_mean_pool(h, batch, num_graphs)
            max_pool = _segment_max_pool(h, batch, num_graphs)

            att_logits = self.att_gate(h)  # [N, 1]
            att_weights = _segment_softmax(att_logits, batch, num_graphs)  # [N, 1]

            att_pool = torch.zeros(
                num_graphs, h.size(1), dtype=h.dtype, device=h.device
            )
            att_pool.index_add_(0, batch, h * att_weights)

            graph_emb = torch.cat([mean_pool, max_pool, att_pool], dim=-1)  # [B, 192]
            logits: torch.Tensor = self.classifier(graph_emb)  # [B, 2]

            if return_attention:
                return logits, att_weights.squeeze(-1)
            return logits


def extract_top_attention_nodes(
    weights: Sequence[float],
    node_meta: Sequence[dict[str, Any]],
    top_k: int = 10,
) -> list[AttentionNode]:
    """Return top-K highest-attention CPG nodes deduplicated by `lineNumber`."""
    indexed = sorted(
        zip(weights, node_meta, strict=False),
        key=lambda item: float(item[0]),
        reverse=True,
    )
    results: list[AttentionNode] = []
    seen_lines: set[int] = set()

    for weight, meta in indexed:
        ln = meta.get("lineNumber")
        if isinstance(ln, int):
            if ln in seen_lines:
                continue
            seen_lines.add(ln)
        raw_id = meta.get("id")
        node_id = raw_id if isinstance(raw_id, (int, str)) else None
        results.append(
            AttentionNode(
                node_id=node_id,
                label=str(meta.get("_label") or "UNKNOWN"),
                line_number=ln if isinstance(ln, int) else None,
                code=str(meta.get("code") or ""),
                weight=float(weight),
            )
        )
        if len(results) >= top_k:
            break
    return results


def resolve_model_checkpoint(settings: GraphNinjaSettings) -> Path:
    """Locate `best_model.pt` locally or download it from HuggingFace when enabled."""
    candidates: list[Path] = [settings.gnn_model_path]
    gn_home = os.environ.get("GRAPHNINJA_HOME", "").strip()
    if gn_home:
        candidates.append(Path(gn_home) / "models" / settings.gnn_hf_filename)
    candidates.append(Path("/opt/graphninja/models") / settings.gnn_hf_filename)

    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()

    if not settings.gnn_auto_download:
        raise FileNotFoundError(
            f"FastVulnGNN checkpoint not found at `{settings.gnn_model_path}` "
            "and `gnn_auto_download` is disabled."
        )

    cache_path = settings.resolved_work_dir / "models" / settings.gnn_hf_filename
    if cache_path.is_file():
        return cache_path.resolve()

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    url = (
        f"https://huggingface.co/{settings.gnn_hf_repo}"
        f"/resolve/main/{settings.gnn_hf_filename}"
    )
    tmp_path = cache_path.with_suffix(".pt.tmp")
    try:
        with httpx.stream("GET", url, follow_redirects=True, timeout=60.0) as resp:
            resp.raise_for_status()
            with tmp_path.open("wb") as fh:
                for chunk in resp.iter_bytes():
                    fh.write(chunk)
        tmp_path.replace(cache_path)
    except httpx.HTTPError as exc:
        tmp_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"Failed to download FastVulnGNN checkpoint from `{url}`: {exc}"
        ) from exc

    return cache_path.resolve()


def load_fastvulngnn_checkpoint(model_path: Path) -> tuple[Any, bool]:
    """Load `best_model.pt` on CPU and return `(model, add_reverse_edges)`."""
    if not TORCH_AVAILABLE:
        raise RuntimeError(
            "PyTorch is required for FastVulnGNN inference. Install dependencies via `uv sync`."
        )
    if not model_path.is_file():
        raise FileNotFoundError(
            f"FastVulnGNN checkpoint not found at `{model_path}`. "
            "Download from https://huggingface.co/PositiveZ3r0/FastVulnGNN or set GRAPHNINJA_GNN_MODEL_PATH."
        )

    torch.set_num_threads(min(4, os.cpu_count() or 1))
    ckpt = torch.load(str(model_path), map_location="cpu", weights_only=False)
    model_kwargs = ckpt.get("model_kwargs") or {
        "node_feat": NODE_FEAT_DIM,
        "edge_feat": EDGE_FEAT_DIM,
        "hidden": 64,
        "layers": 3,
        "dropout": 0.3,
    }
    add_reverse_edges = bool(ckpt.get("add_reverse_edges", True))

    model = FastVulnGNN(**model_kwargs)
    model.load_state_dict(ckpt["model_state_dict"])
    model.eval()
    return model, add_reverse_edges
