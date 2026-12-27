#!/usr/bin/env bash
set -euo pipefail

# GitHub Actions mounts the checked-out repository at $GITHUB_WORKSPACE
REPO_DIR="${GITHUB_WORKSPACE:-$(pwd)}"
git config --global --add safe.directory "$REPO_DIR" || true

# GitHub Actions exports hyphenated inputs as INPUT_FOO-BAR (which bash cannot
# expand directly as $INPUT_FOO-BAR). Read via printenv with underscore fallback.
get_input() {
  local key="$1"
  local fallback="${2:-}"
  local val=""
  val="$(printenv "INPUT_${key}" 2>/dev/null || true)"
  if [ -z "$val" ]; then
    val="$(printenv "INPUT_${key//-/_}" 2>/dev/null || true)"
  fi
  if [ -z "$val" ]; then
    val="$fallback"
  fi
  printf '%s' "$val"
}

export GRAPHNINJA_GEMINI_API_KEY="$(get_input "GEMINI-API-KEY" "${GEMINI_API_KEY:-}")"
export GRAPHNINJA_GITHUB_TOKEN="$(get_input "GITHUB-TOKEN" "${GITHUB_TOKEN:-}")"
export GRAPHNINJA_GEMINI_MODEL="$(get_input "GEMINI-MODEL" "gemini-4-hydrogen")"
export GRAPHNINJA_BASE_SHA="$(get_input "BASE-SHA" "")"
export GRAPHNINJA_HEAD_SHA="$(get_input "HEAD-SHA" "HEAD")"
export GRAPHNINJA_JOERN_JAVA_OPTS="$(get_input "JOERN-JAVA-OPTS" "-Xmx4g")"
export GRAPHNINJA_SLICE_MODE="$(get_input "SLICE-MODE" "auto")"
export GRAPHNINJA_SLICE_NODE_THRESHOLD="$(get_input "SLICE-NODE-THRESHOLD" "800")"
export GRAPHNINJA_GNN_THRESHOLD="$(get_input "GNN-THRESHOLD" "0.50")"
export GRAPHNINJA_MAX_CANDIDATES="$(get_input "MAX-CANDIDATES" "15")"
export GRAPHNINJA_MAX_AGENT_TURNS="$(get_input "MAX-AGENT-TURNS" "12")"
export GRAPHNINJA_FAIL_ON_SEVERITY="$(get_input "FAIL-ON-SEVERITY" "high")"
export GRAPHNINJA_DRY_RUN="$(get_input "DRY-RUN" "false")"

GNN_MODEL_PATH_VAL="$(get_input "GNN-MODEL-PATH" "")"
if [ -n "$GNN_MODEL_PATH_VAL" ]; then
  export GRAPHNINJA_GNN_MODEL_PATH="$GNN_MODEL_PATH_VAL"
fi

exec graphninja action --repo "$REPO_DIR" "$@"
