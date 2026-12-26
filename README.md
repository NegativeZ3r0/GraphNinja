# GraphNinja (v0.2.0 Experimental — FastVulnGNN + Intra-Procedural CPG)

**GraphNinja v0.2.0** is the experimental release branch of GraphNinja's Agentic SAST pipeline for C/C++ pull requests. It shifts Stage 1–3 to **intra-procedural Code Property Graphs (CPGs)** generated with **Joern v2.0.x (`v2.0.448`)**—matching the exact MegaVul graph representation—and introduces **FastVulnGNN** (`PositiveZ3r0/FastVulnGNN`) as a fast CPU-only Stage-3 filter and ranker before invoking the Google Gemini security agent.

Built with **Python 3.14**, **`uv`**, **Joern `v2.0.448`**, and **CPU-only PyTorch**.

## Choosing Between `GraphNinja@v0.1.x` and `GraphNinja@v0.2.x`

| Release Track | GitHub Action Reference | Joern Version | CPG Scope | Stage 3 Filtering | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Default** | `negativez3r0/GraphNinja@v0.1.x` | Latest `v4.0.x` | Full-codebase inter-procedural CPG | Pure PR-anchored taint slicing | Default / Stable |
| **Experimental** | `negativez3r0/GraphNinja@v0.2.x` | Latest `v2.0.x` (`v2.0.448`) | Diff-scoped intra-procedural function CPGs (MegaVul format) | **FastVulnGNN** probability filter, ranker & attention extraction | Experimental |

---

## Architecture (5-Stage Pipeline)

```mermaid
flowchart LR
    PR["Pull Request\n(Feature Branch)"] --> S1["Stage 1\nDiff-Scoped CPG\n(Joern v2.0.448)"]
    S1 --> S2["Stage 2\nIntra-Procedural CPG Export\n(export_pr_cpgs.sc)"]
    S2 --> S3["Stage 3\nFastVulnGNN Filter, Rank\n& Attention Context"]
    S3 -->|"Flagged >= threshold"| S4["Stage 4\nGemini Agentic Loop\n+ Joern CPG Tool Calls"]
    S4 <-->|"Hot CPG Queries"| S1
    S4 --> S5["Stage 5\nGitHub PR Review\n+ Inline Suggestions"]
```

1. **Stage 1 — Diff-Scoped Joern v2.0.x CPG (`stages/cpg_builder.py`)**: Stages PR-modified C/C++ files and depth-1 local `#include "..."` headers and builds `cpg.bin` with Joern `v2.0.448` (`joern-parse --language c`).
2. **Stage 2 — Intra-Procedural Function CPG Extraction (`stages/intra_cpg_extractor.py`, `joern_scripts/export_pr_cpgs.sc`)**: Runs `run.ossdataflow` in Joern `v2.0.448` and exports each PR-modified C/C++ function's intra-procedural CPG JSON in exact MegaVul format (33 node types, 21 edge types, 1-hop MegaVul context expansion, adaptive bidirectional taint slicing above `slice-node-threshold`, and intra-procedural taint paths).
3. **Stage 3 — FastVulnGNN Filtering, Ranking & Context Engineering (`gnn/`, `stages/gnn_ranker.py`, `context/engineer.py`)**: Extracts exact 38-dim node features and 21-dim edge features (with symmetric reverse edges for `ALIAS_OF`, `PARAMETER_LINK`, `REF`, `BINDS`, `BINDS_TO`), scores every modified function on CPU using the pre-trained **FastVulnGNN** checkpoint (`69,315` parameters, hosted at [PositiveZ3r0/FastVulnGNN](https://huggingface.co/PositiveZ3r0/FastVulnGNN), trained via [NegativeZ3r0/FYP-model](https://github.com/NegativeZ3r0/FYP-model)), extracts top-K attention-weighted CPG nodes, filters by `gnn-threshold`, and ranks top candidates for Gemini. If zero functions meet `gnn-threshold`, Stage 4 is skipped to save LLM tokens.
4. **Stage 4 — Joern-Powered Agentic Verification (`llm/tools.py`, `llm/agent.py`)**: Runs a bounded multi-turn Google Gemini (`google-genai`) loop equipped with `inspect_symbol`, `find_references`, and `read_file` to verify true positives, check guards/struct layouts, and generate drop-in C/C++ patches.
5. **Stage 5 — GitHub PR Output (`github/reporter.py`)**: Publishes a PR Review with the FastVulnGNN ranking breakdown, executive summary, CWE explanations, and native GitHub ```` ```suggestion ```` blocks (with 422 issue-comment fallback and graceful 403 skip on fork PRs).

---

## FastVulnGNN Threshold Tuning

On the held-out MegaVul test split (660 graphs), `PositiveZ3r0/FastVulnGNN` achieves **0.7937 PR-AUC** and **0.7779 ROC-AUC** (`87.69%` precision / `34.55%` recall at `0.50`; `73.64%` precision at `70%` recall). Adjust `gnn-threshold` to trade off recall vs. LLM volume:
- Lower (`0.30`–`0.45`): higher recall, more candidates forwarded to Gemini.
- Default (`0.50`): balanced Stage-3 filter.
- Higher (`0.60`–`0.75`): stricter high-precision triage.

---

## Using as a Containerized GitHub Action

```yaml
name: GraphNinja Agentic SAST (v0.2.0 Experimental)
on:
  pull_request:
    paths: ["**/*.c", "**/*.cpp", "**/*.cc", "**/*.h", "**/*.hpp"]

permissions:
  contents: read
  pull-requests: write

jobs:
  sast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: negativez3r0/GraphNinja@v0.2.0
        with:
          gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
          github-token: ${{ secrets.GITHUB_TOKEN }}
          gemini-model: "gemini-4-hydrogen"
          gnn-threshold: "0.50"
          max-candidates: "15"
          slice-mode: "auto"
          fail-on-severity: "high"
```

---

## Local Development (`uv`)

```bash
uv python install 3.14
uv sync --dev
uv run ruff check .
uv run mypy src
uv run pytest -v
```

For local runs without a pre-downloaded checkpoint, GraphNinja automatically downloads `best_model.pt` from `https://huggingface.co/PositiveZ3r0/FastVulnGNN` into `.graphninja/models/best_model.pt` (the Docker image bakes the checkpoint directly into `/opt/graphninja/models/best_model.pt`).

```bash
export GRAPHNINJA_GEMINI_API_KEY="your-gemini-api-key"
uv run graphninja analyze \
  --repo /path/to/cpp-repo \
  --base-sha main \
  --head-sha HEAD \
  --gnn-threshold 0.50 \
  --dry-run
```
