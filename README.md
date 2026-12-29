# GraphNinja

Welcome to **GraphNinja**! 👋

GraphNinja is an automated security reviewer for **C and C++ Pull Requests**, packaged as a ready-to-use **GitHub Action**. Instead of making you wade through walls of noisy static-analysis warnings, it traces real data flows across your codebase using [Joern](https://joern.io/) Code Property Graphs (CPGs), hands the suspicious paths to a **Google Gemini** security agent to double-check, and posts **clear explanations and drop-in patch suggestions** right on your PR diff.

- **Zero setup to try** — drop one workflow file into your C/C++ repo and go.
- **Low noise** — focuses on PR-scoped, inter-procedural taint flows instead of dumping every legacy issue in the repo.
- **Actionable fixes** — posts native GitHub ```` ```suggestion ```` blocks you can commit in a single click.

> [!NOTE]
> **Looking for the experimental GNN version?**
> Check out the [`gnn` branch](https://github.com/negativez3r0/GraphNinja/tree/gnn) (`v0.2.x`), which pairs diff-scoped intra-procedural CPGs (Joern `v2.0.x`) with **FastVulnGNN** as a fast CPU-only vulnerability filter and ranker before calling Gemini.
>
> | Track | Branch / Action Ref | CPG Scope | Stage 3 Filtering | Status |
> | :--- | :--- | :--- | :--- | :--- |
> | **Default (this branch)** | `main` · `negativez3r0/GraphNinja@v0.1` | Full-codebase inter-procedural CPG (Joern `v4.0.x`) | PR-anchored taint slicing | Stable |
> | **Experimental** | [`gnn`](https://github.com/negativez3r0/GraphNinja/tree/gnn) · `negativez3r0/GraphNinja@v0.2` | Diff-scoped intra-procedural CPGs (Joern `v2.0.x`) | **FastVulnGNN** probability filter, ranker & attention context | Experimental |

---

## Use It as a GitHub Action

The easiest way to get started with GraphNinja is to add it to any C/C++ repository as a GitHub Action.

### 1. Add your Gemini API key

In your repository, go to **Settings → Secrets and variables → Actions** and add a repository secret named `GEMINI_API_KEY`.

### 2. Create a workflow file

Add `.github/workflows/graphninja.yml` to your repository (you can also copy `.github/workflows/graphninja-example.yml`):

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

      - uses: negativez3r0/GraphNinja@v0.1
        with:
          gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
          github-token: ${{ secrets.GITHUB_TOKEN }}
          gemini-model: "gemini-4-hydrogen"
          fail-on-severity: "high"
```

That's it! On your next C/C++ Pull Request, GraphNinja will post a review summary table along with inline CWE/root-cause explanations and one-click patch suggestions.

> [!TIP]
> Make sure `fetch-depth: 0` is set on `actions/checkout@v4` so GraphNinja can accurately diff your PR against its base commit.

<details>
<summary><strong>Action Inputs & Outputs</strong></summary>

#### Inputs

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `gemini-api-key` | Yes | — | Google Gemini API key used by the agentic SAST reviewer |
| `github-token` | Yes | — | GitHub token with `pull-requests: write` and `contents: read` |
| `gemini-model` | No | `gemini-4-hydrogen` | Gemini model identifier |
| `base-sha` | No | PR base SHA | Base commit SHA or ref for diff comparison |
| `head-sha` | No | `HEAD` | Head commit SHA or ref for the feature branch |
| `joern-java-opts` | No | `-Xmx4g` | JVM memory flags passed to Joern |
| `max-agent-turns` | No | `12` | Maximum Gemini tool-calling turns per PR review |
| `max-slices` | No | `25` | Maximum taint slices forwarded into the LLM context |
| `fail-on-severity` | No | `high` | Fail the workflow at or above this severity (`none`, `low`, `medium`, `high`, `critical`) |
| `dry-run` | No | `false` | If `'true'`, skip posting to GitHub and write local report artifacts only |

#### Outputs

| Output | Description |
| :--- | :--- |
| `findings-count` | Total number of verified vulnerabilities found |
| `highest-severity` | Highest severity detected (`none`, `low`, `medium`, `high`, `critical`) |
| `report-json` | Path to the generated JSON report inside the workspace |
| `report-markdown` | Path to the generated Markdown report inside the workspace |

</details>

---

## How It Works (5-Stage Pipeline)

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
2. **Stage 2 — PR-Anchored Taint Slicing (`stages/taint_slicer.py`)**: Starts a persistent `joern --server` session with `cpg.bin` loaded in memory, parses the PR unified diff, and runs inter-procedural `reachableByFlows` queries between common C/C++ sources (`argv`, `getenv`, `recv`, `read`, `fgets`, `scanf`, `SSL_read`, `cin`, etc.) and dangerous sinks (`strcpy`, `sprintf`, `memcpy`, `system`, `popen`, `printf`, `free`, `fopen`, `sqlite3_exec`, etc.) touching changed files.
3. **Stage 3 — Context Engineering (`context/engineer.py`)**: Deduplicates overlapping slices by sink site, prioritizes high-risk PR-touching flows, attaches numbered surrounding source snippets and PR diff hunks, and enforces a strict character/token budget before calling Gemini.
4. **Stage 4 — Joern-Powered Agentic Exploration (`llm/tools.py`, `llm/agent.py`)**: Runs a bounded multi-turn Google Gemini (`google-genai`) loop equipped with 3 focused tools backed by the live Joern CPG and repo checkout:
   - `inspect_symbol` — unified CPG lookup (function source, callers, callees, bounds/guard checks, and struct/class member layouts)
   - `find_references` — cross-file call sites/uses plus optional inter-procedural `trace_to_sink` dataflow
   - `read_file` — exact numbered source lines for patch construction
5. **Stage 5 — GitHub PR Output (`github/reporter.py`)**: Publishes a PR Review with an executive summary table, CWE/root-cause explanations, and native GitHub ```` ```suggestion ```` blocks anchored to exact diff lines (with automatic fallback for out-of-diff findings).

---

## Local Development (with `uv`)

Built with **Python 3.14** and **`uv`**.

### Prerequisites

- [`uv`](https://docs.astral.sh/uv/) (`curl -LsSf https://astral.sh/uv/install.sh | sh`)
- Java 21 + [Joern CLI](https://joern.io/) on `PATH` (only needed for live CPG runs; unit tests run without Joern)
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

---

## Contributing & Feedback

Issues, ideas, and PRs are always welcome! If you run into trouble, have a feature request, or want to share feedback on the experimental [`gnn`](https://github.com/negativez3r0/GraphNinja/tree/gnn) branch, feel free to open an issue or pull request.
