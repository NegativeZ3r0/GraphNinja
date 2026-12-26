# Changelog

All notable changes to GraphNinja will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-26 (Experimental)

### Added
- **Experimental Stage-3 FastVulnGNN Filter & Ranker** (`src/graphninja/gnn/`, `src/graphninja/stages/gnn_ranker.py`): Pure-PyTorch CPU-only `FastVulnGNN` (69,315 params) matching `NegativeZ3r0/FYP-model` and loading weights from `PositiveZ3r0/FastVulnGNN` on Hugging Face (baked into the Docker image and auto-downloaded on demand for local runs).
- **Intra-Procedural Joern v2.0.x CPG Extraction** (`src/graphninja/stages/intra_cpg_extractor.py`, `joern_scripts/export_pr_cpgs.sc`): Diff-scoped staging of modified C/C++ files + depth-1 local headers, `run.ossdataflow`, MegaVul-aligned 33-node / 21-edge JSON export, and adaptive bidirectional taint slicing.
- **Attention-Guided Context Engineering**: Forwards FastVulnGNN vulnerability probabilities, top-K attention-weighted CPG nodes/lines, and intra-procedural taint paths to Gemini; skips Stage 4 LLM calls when zero functions exceed `gnn-threshold`.
- New GitHub Action inputs (`gnn-threshold`, `max-candidates`, `slice-mode`, `slice-node-threshold`, `gnn-model-path`) and output (`gnn-flagged-count`), plus a collapsible FastVulnGNN ranking table in PR summaries.

### Changed
- Pinned Joern CLI in `Dockerfile` to **`v2.0.448`** (latest Joern `v2.0.x` release) to match MegaVul / FastVulnGNN training CPG schemas. Users who prefer default full-codebase inter-procedural taint slicing on Joern `v4.0.x` should continue using `negativez3r0/GraphNinja@v0.1.x`.

## [0.1.0] - 2026-12-21

### Added
- 5-stage Agentic C/C++ SAST pipeline powered by Joern v4.0.x inter-procedural CPG taint slicing and Google Gemini (`google-genai`).
- Containerized GitHub Action (`action.yml`, `Dockerfile`) with pinned Joern CLI and `uv.lock` reproducible installs.
- GitHub PR review reporting with inline ```` ```suggestion ```` blocks, `GITHUB_STEP_SUMMARY` output, idempotent issue-comment fallback on 422, and graceful skip on read-only fork PR tokens (403).
- Token usage tracking (`prompt_tokens` / `output_tokens`) in JSON and Markdown reports.
- Local CLI (`graphninja analyze`, `graphninja --version`) with configurable Joern timeouts and ignored directories.
