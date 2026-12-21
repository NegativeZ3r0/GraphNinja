# Changelog

All notable changes to GraphNinja will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-21

### Added
- 5-stage Agentic C/C++ SAST pipeline powered by Joern CPG taint slicing and Google Gemini (`google-genai`).
- Containerized GitHub Action (`action.yml`, `Dockerfile`) with pinned Joern CLI and `uv.lock` reproducible installs.
- GitHub PR review reporting with inline ```` ```suggestion ```` blocks, `GITHUB_STEP_SUMMARY` output, idempotent issue-comment fallback on 422, and graceful skip on read-only fork PR tokens (403).
- Token usage tracking (`prompt_tokens` / `output_tokens`) in JSON and Markdown reports.
- Local CLI (`graphninja analyze`, `graphninja --version`) with configurable Joern timeouts and ignored directories.
