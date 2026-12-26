# FastVulnGNN Checkpoint (`best_model.pt`)

GraphNinja v0.2.0 uses the pre-trained **FastVulnGNN** checkpoint hosted on Hugging Face:

- **Checkpoint**: https://huggingface.co/PositiveZ3r0/FastVulnGNN (`best_model.pt`)
- **Training Repo**: https://github.com/NegativeZ3r0/FYP-model

## How the Checkpoint is Loaded

1. **Docker / GitHub Action**: `Dockerfile` downloads `best_model.pt` from Hugging Face at build time and bakes it into `/opt/graphninja/models/best_model.pt` (`GRAPHNINJA_GNN_MODEL_PATH`).
2. **Local CLI (`graphninja analyze`)**: If `models/best_model.pt` is not present locally, GraphNinja automatically downloads it from `PositiveZ3r0/FastVulnGNN` into `.graphninja/models/best_model.pt` on first run.
3. **Custom Checkpoint**: Override via `--model-path /path/to/best_model.pt`, `GRAPHNINJA_GNN_MODEL_PATH`, or the `gnn-model-path` GitHub Action input.
