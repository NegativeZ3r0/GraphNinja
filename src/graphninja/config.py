"""Configuration models and exact MegaVul/FastVulnGNN CPG vocabularies for GraphNinja v0.2.0."""

from __future__ import annotations

import os
from enum import StrEnum
from pathlib import Path
from typing import Final, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_CPP_EXTENSIONS: Final[tuple[str, ...]] = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".c++",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
    ".h++",
)

DEFAULT_IGNORED_DIRS: Final[tuple[str, ...]] = (
    ".git",
    ".graphninja",
    ".venv",
    "node_modules",
    "build",
    "cmake-build-debug",
    "cmake-build-release",
    "third_party",
    "vendor",
)

# ---------------------------------------------------------------------------
# Exact MegaVul / FastVulnGNN CPG Vocabularies (DO NOT REORDER)
# ---------------------------------------------------------------------------

NODE_TYPES: Final[tuple[str, ...]] = (
    "METHOD",
    "IDENTIFIER",
    "CALL",
    "CONTROL_STRUCTURE",
    "LITERAL",
    "LOCAL",
    "RETURN",
    "BLOCK",
    "FIELD_IDENTIFIER",
    "METHOD_PARAMETER_IN",
    "METHOD_PARAMETER_OUT",
    "METHOD_RETURN",
    "TYPE_REF",
    "TYPE",
    "TYPE_DECL",
    "TYPE_ARGUMENT",
    "TYPE_PARAMETER",
    "BINDING",
    "COMMENT",
    "FILE",
    "JUMP_TARGET",
    "META_DATA",
    "NAMESPACE",
    "NAMESPACE_BLOCK",
    "MEMBER",
    "MODIFIER",
    "METHOD_REF",
    "CLOSURE_BINDING",
    "ANNOTATION",
    "ANNOTATION_LITERAL",
    "ANNOTATION_PARAMETER",
    "ANNOTATION_PARAMETER_ASSIGN",
    "UNKNOWN",
)

NUM_NODE_TYPES: Final[int] = len(NODE_TYPES)  # 33
UNKNOWN_NODE_TYPE_IDX: Final[int] = NODE_TYPES.index("UNKNOWN")  # 32
NODE_TYPE_TO_IDX: Final[dict[str, int]] = {t: i for i, t in enumerate(NODE_TYPES)}
NODE_FEAT_DIM: Final[int] = NUM_NODE_TYPES + 5  # 38

EDGE_TYPES: Final[tuple[str, ...]] = (
    "AST",
    "CFG",
    "REACHING_DEF",
    "CALL",
    "DOMINATE",
    "POST_DOMINATE",
    "CONTAINS",
    "REF",
    "EVAL_TYPE",
    "ARGUMENT",
    "PARAMETER_LINK",
    "SOURCE_FILE",
    "BINDS",
    "RECEIVER",
    "CONDITION",
    "BINDS_TO",
    "INHERITS_FROM",
    "ALIAS_OF",
    "TAGGED_BY",
    "CAPTURE",
    "CDG",
)

NUM_EDGE_TYPES: Final[int] = len(EDGE_TYPES)  # 21
EDGE_TYPE_TO_IDX: Final[dict[str, int]] = {t: i for i, t in enumerate(EDGE_TYPES)}
EDGE_FEAT_DIM: Final[int] = NUM_EDGE_TYPES  # 21

SYMMETRIC_EDGE_TYPES: Final[frozenset[str]] = frozenset(
    {
        "ALIAS_OF",
        "PARAMETER_LINK",
        "REF",
        "BINDS",
        "BINDS_TO",
    }
)

MIN_GRAPH_NODES: Final[int] = 3
MAX_GRAPH_NODES: Final[int] = 2000


def _default_joern_script_path() -> Path:
    env_home = os.environ.get("GRAPHNINJA_HOME", "").strip()
    if env_home:
        candidate = Path(env_home) / "joern_scripts" / "export_pr_cpgs.sc"
        if candidate.is_file():
            return candidate
    return Path(__file__).resolve().parents[2] / "joern_scripts" / "export_pr_cpgs.sc"


def _default_model_path() -> Path:
    env_home = os.environ.get("GRAPHNINJA_HOME", "").strip()
    if env_home:
        candidate = Path(env_home) / "models" / "best_model.pt"
        if candidate.is_file():
            return candidate
    return Path("models/best_model.pt")


class Severity(StrEnum):
    """Normalized vulnerability severity levels."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.NONE: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


class GraphNinjaSettings(BaseSettings):
    """Runtime settings populated from environment variables or GitHub Action inputs."""

    model_config = SettingsConfigDict(
        env_prefix="GRAPHNINJA_",
        env_file=".env",
        extra="ignore",
    )

    # Repository & Git refs
    repo_path: Path = Field(default_factory=Path.cwd)
    base_sha: str = Field(default="")
    head_sha: str = Field(default="HEAD")
    work_dir: Path = Field(default=Path(".graphninja"))

    # Joern 2.0.x intra-procedural CPG & server settings
    joern_parse_bin: str = Field(default="joern-parse")
    joern_bin: str = Field(default="joern")
    joern_script_path: Path = Field(default_factory=_default_joern_script_path)
    joern_java_opts: str = Field(default="-Xmx4g")
    joern_server_host: str = Field(default="127.0.0.1")
    joern_server_port: int = Field(default=0, ge=0, le=65535)
    joern_parse_timeout_s: int = Field(default=600, ge=30, le=3600)
    joern_export_timeout_s: int = Field(default=300, ge=30, le=3600)
    joern_startup_timeout_s: int = Field(default=120, ge=10, le=600)
    joern_query_timeout_s: int = Field(default=90, ge=5, le=600)
    slice_mode: Literal["auto", "always", "never"] = Field(default="auto")
    slice_node_threshold: int = Field(
        default=800, ge=MIN_GRAPH_NODES, le=MAX_GRAPH_NODES
    )
    max_graph_nodes: int = Field(
        default=MAX_GRAPH_NODES, ge=MIN_GRAPH_NODES, le=MAX_GRAPH_NODES
    )
    cpg_input_dir: Path | None = Field(default=None)

    # FastVulnGNN Stage 3 filter & ranker settings
    gnn_model_path: Path = Field(default_factory=_default_model_path)
    gnn_hf_repo: str = Field(default="PositiveZ3r0/FastVulnGNN")
    gnn_hf_filename: str = Field(default="best_model.pt")
    gnn_auto_download: bool = Field(default=True)
    gnn_threshold: float = Field(default=0.50, ge=0.0, le=1.0)
    gnn_batch_size: int = Field(default=16, ge=1, le=256)
    gnn_top_k_attention: int = Field(default=10, ge=1, le=50)
    max_candidates: int = Field(default=15, ge=1, le=100)

    # Context engineering & file scoping
    max_context_chars: int = Field(default=90_000, ge=8_000, le=400_000)
    target_extensions: tuple[str, ...] = Field(default=DEFAULT_CPP_EXTENSIONS)
    ignored_dirs: tuple[str, ...] = Field(default=DEFAULT_IGNORED_DIRS)

    # Google Gemini API settings
    gemini_api_key: str = Field(default="")
    gemini_model: str = Field(default="gemini-4-hydrogen")
    gemini_fallback_models: tuple[str, ...] = Field(
        default=("gemini-3.8-flash",),
        description="Fallback Gemini models tried if the primary model hits repeated 503/429 errors.",
    )
    max_agent_turns: int = Field(default=12, ge=1, le=40)
    llm_temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    llm_max_retries: int = Field(default=4, ge=0, le=12)
    llm_retry_base_delay_s: float = Field(default=2.0, ge=0.1, le=30.0)
    llm_retry_max_delay_s: float = Field(default=30.0, ge=1.0, le=120.0)
    llm_request_timeout_s: int = Field(default=180, ge=5, le=600)

    # GitHub reporting settings
    github_token: str = Field(default="")
    github_api_url: str = Field(default="https://api.github.com")
    github_repository: str = Field(default="")
    pr_number: int | None = Field(default=None)
    fail_on_severity: Severity = Field(default=Severity.HIGH)
    dry_run: bool = Field(default=False)

    @field_validator("fail_on_severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower() or "none"
        return value

    @field_validator("slice_mode", mode="before")
    @classmethod
    def _normalize_slice_mode(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower() or "auto"
        return value

    @property
    def resolved_work_dir(self) -> Path:
        if self.work_dir.is_absolute():
            return self.work_dir
        return self.repo_path / self.work_dir
