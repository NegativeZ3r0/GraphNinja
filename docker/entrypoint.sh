#!/usr/bin/env bash
set -euo pipefail

# GitHub Actions mounts the checked-out repository at $GITHUB_WORKSPACE
REPO_DIR="${GITHUB_WORKSPACE:-$(pwd)}"
git config --global --add safe.directory "$REPO_DIR" || true

# Map GitHub Action INPUT_* environment variables into GRAPHNINJA_* settings
export GRAPHNINJA_GEMINI_API_KEY="${INPUT_GEMINI_API_KEY:-${GEMINI_API_KEY:-}}"
export GRAPHNINJA_GITHUB_TOKEN="${INPUT_GITHUB_TOKEN:-${GITHUB_TOKEN:-}}"
export GRAPHNINJA_GEMINI_MODEL="${INPUT_GEMINI_MODEL:-gemini-4-hydrogen}"
export GRAPHNINJA_BASE_SHA="${INPUT_BASE_SHA:-}"
export GRAPHNINJA_HEAD_SHA="${INPUT_HEAD_SHA:-HEAD}"
export GRAPHNINJA_JOERN_JAVA_OPTS="${INPUT_JOERN_JAVA_OPTS:--Xmx4g}"
export GRAPHNINJA_MAX_AGENT_TURNS="${INPUT_MAX_AGENT_TURNS:-12}"
export GRAPHNINJA_MAX_SLICES="${INPUT_MAX_SLICES:-25}"
export GRAPHNINJA_FAIL_ON_SEVERITY="${INPUT_FAIL_ON_SEVERITY:-high}"
export GRAPHNINJA_DRY_RUN="${INPUT_DRY_RUN:-false}"

exec graphninja action --repo "$REPO_DIR" "$@"
