# GraphNinja

**GraphNinja** is an Agentic Static Application Security Testing (SAST) pipeline for C/C++ codebases, packaged as a containerized GitHub Action. It combines whole-codebase **Joern Code Property Graphs (CPG)**, inter-procedural **PR-scoped taint slicing**, and a **Google Gemini** tool-calling security agent to explain confirmed vulnerabilities and post drop-in GitHub patch suggestions directly on Pull Requests.

Built with **Python 3.14** and **`uv`**.

---

## Architecture (5-Stage Pipeline)

```mermaid
flowchart LR
    PR["Pull Request\n(Feature Branch)"] --> S1["Stage 1\nFull Codebase CPG\n(joern-parse)"]
    S1 --> S2["Stage 2\nPR-Anchored Taint Slicing\n(Joern Server /query-sync)"]
    S2 --> S3["Stage 3\nContext Engineering\n(Dedupe, Rank, Budget)"]
    S3 --> S4["Stage 4\nGemini Agentic Loop\n+ Joern CPG Tool Calls"]
    S4 <-->|"Hot CPG Queries"| S2
    S4 --> S5["Stage 5\nGitHub PR Review\n+ Inline Suggestions"]
```

1. **Stage 1 — Full Codebase CPG (`stages/cpg_builder.py`)**: Indexes the entire checked-out C/C++ feature branch into a single `cpg.bin` using `joern-parse --language c` so inter-procedural call chains, headers, and struct definitions across translation units are preserved.
2. **Stage 2 — PR-Anchored Taint Slicing (`stages/taint_slicer.py`)**: Starts a persistent `joern --server` session with the compiled `cpg.bin` loaded in memory, parses the PR unified diff, and executes inter-procedural `reachableByFlows` queries between well-known C/C++ sources (`argv`, `getenv`, `recv`, `read`, `fgets`, `scanf`, `SSL_read`, `cin`, etc.) and dangerous sinks (`strcpy`, `sprintf`, `memcpy`, `system`, `popen`, `printf`, `free`, `fopen`, `sqlite3_exec`, etc.) touching changed files.
3. **Stage 3 — Context Engineering (`context/engineer.py`)**: Deduplicates overlapping slices by sink site, prioritizes PR-touching high-risk flows, attaches numbered surrounding source snippets and PR diff hunks, and enforces a strict character/token budget before calling Gemini.
4. **Stage 4 — Joern-Powered Agentic Exploration (`llm/tools.py`, `llm/agent.py`)**: Runs a bounded multi-turn Google Gemini (`google-genai`) loop equipped with 3 familiar, token-efficient tools backed by the live Joern CPG and repo checkout:
   - `inspect_symbol` (unified CPG lookup: function source, callers, callees, bounds/guard checks, and struct/class member layouts)
   - `find_references` (cross-file call sites/uses plus optional inter-procedural `trace_to_sink` dataflow)
   - `read_file` (exact numbered source lines for patch construction)
5. **Stage 5 — GitHub PR Output (`github/reporter.py`)**: Publishes a PR Review with an executive summary table, CWE/root-cause explanations, and native GitHub ```` ```suggestion ```` blocks anchored to exact diff lines (with automatic fallback for out-of-diff findings).

---

## Quick Start (Local Development with `uv`)

### Prerequisites
- [`uv`](https://docs.astral.sh/uv/) installed (`curl -LsSf https://astral.sh/uv/install.sh | sh`)
- Java 21 + [Joern CLI](https://joern.io/) on `PATH` (for live CPG runs; unit tests run without Joern)
- A Google Gemini API key (`GRAPHNINJA_GEMINI_API_KEY`)

### Install & Run Tests

```bash
uv python install 3.14
uv sync --dev
uv run pytest -v
```

### Run Locally Against a C/C++ Repo (Dry Run)

```bash
export GRAPHNINJA_GEMINI_API_KEY="your-gemini-api-key"
uv run graphninja analyze \
  --repo /path/to/cpp-repo \
  --base-sha main \
  --head-sha HEAD \
  --dry-run
```

Reports are written to `<repo>/.graphninja/graphninja-report.md` and `<repo>/.graphninja/graphninja-report.json`.

---

## Using as a Containerized GitHub Action

Add `.github/workflows/graphninja.yml` to any C/C++ repository (see `.github/workflows/graphninja-example.yml`):

```yaml
name: GraphNinja Agentic SAST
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
      - uses: negativez3r0/GraphNinja@v0.1.0
        with:
          gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
          github-token: ${{ secrets.GITHUB_TOKEN }}
          gemini-model: "gemini-4-hydrogen"
          fail-on-severity: "high"
```

### Build the Docker Image Locally

```bash
docker build -t graphninja:local .
```

---

## Project Layout

```text
GraphNinja/
├── action.yml                          # Containerized GitHub Action definition
├── Dockerfile                          # JDK 21 + Joern + uv + Python 3.14
├── pyproject.toml                      # uv project config (requires-python >= 3.14)
├── .python-version                     # 3.14
├── docker/entrypoint.sh                # Maps INPUT_* env vars to graphninja CLI
├── joern_scripts/taint_slice.sc        # Standalone Joern CPGQL slicing script
├── examples/vulnerable_cpp/            # Sample C++ project with CWE-120 & CWE-78
├── src/graphninja/
│   ├── cli.py                          # `graphninja analyze` & `graphninja action`
│   ├── config.py                       # Pydantic Settings
│   ├── models.py                       # Core Pydantic v2 schemas
│   ├── pipeline.py                     # 5-stage orchestrator
│   ├── git/diff_parser.py              # Unified diff parser for C/C++ hunks
│   ├── joern/{client,queries,session}.py
│   ├── stages/{cpg_builder,taint_slicer}.py
│   ├── context/engineer.py
│   ├── llm/{tools,agent}.py
│   └── github/reporter.py
└── tests/                              # Unit tests (no Joern or API key required)
```
