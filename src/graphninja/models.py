"""Core domain models shared across all five GraphNinja v0.2.0 pipeline stages."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, Self

from pydantic import BaseModel, Field, model_validator

from graphninja.config import Severity


class DiffHunk(BaseModel):
    """A single changed line range within a PR file diff."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str = ""
    patch_lines: list[str] = Field(default_factory=list)

    @property
    def new_end(self) -> int:
        return self.new_start + max(self.new_count - 1, 0)

    def contains_line(self, line: int, margin: int = 0) -> bool:
        return (self.new_start - margin) <= line <= (self.new_end + margin)


class ChangedFile(BaseModel):
    """A C/C++ file added or modified in the pull request."""

    path: str
    status: Literal["added", "modified", "renamed", "deleted"] = "modified"
    hunks: list[DiffHunk] = Field(default_factory=list)
    added_lines: list[int] = Field(default_factory=list)

    def touches_line(self, line: int, margin: int = 0) -> bool:
        return any(h.contains_line(line, margin=margin) for h in self.hunks)

    def format_diff_for_range(self, start_line: int, end_line: int) -> str:
        """Render diff hunks overlapping `[start_line, end_line]`."""
        blocks: list[str] = []
        for hunk in self.hunks:
            if hunk.new_end >= start_line and hunk.new_start <= end_line:
                blocks.append("\n".join(hunk.patch_lines))
        return "\n".join(blocks)


class PRDiffContext(BaseModel):
    """Parsed PR diff metadata for Stages 1, 2, 3, and 5."""

    base_sha: str
    head_sha: str
    changed_files: list[ChangedFile] = Field(default_factory=list)

    @property
    def file_paths(self) -> list[str]:
        return [f.path for f in self.changed_files if f.status != "deleted"]

    def get_file(self, file_path: str) -> ChangedFile | None:
        normalized = file_path.replace("\\", "/").lstrip("./")
        for cf in self.changed_files:
            cf_norm = cf.path.replace("\\", "/").lstrip("./")
            if (
                cf_norm == normalized
                or cf_norm.endswith(f"/{normalized}")
                or normalized.endswith(f"/{cf_norm}")
            ):
                return cf
        return None

    def is_line_in_diff(self, file_path: str, line: int, margin: int = 0) -> bool:
        cf = self.get_file(file_path)
        if cf is None:
            return False
        return cf.touches_line(line, margin=margin)


class CPGBuildResult(BaseModel):
    """Output artifact metadata from Stage 1 (diff-scoped Joern v2.0.x CPG build)."""

    cpg_path: Path
    stage_dir: Path
    manifest_path: Path
    source_root: Path
    cpp_file_count: int
    build_seconds: float


class IntraFunctionCPG(BaseModel):
    """An intra-procedural C/C++ function CPG exported by Joern v2.0.x in Stage 2."""

    file_path: str
    function_name: str
    full_name: str
    start_line: int
    end_line: int
    total_method_nodes: int
    exported_nodes: int
    was_sliced: bool = False
    slice_mode: str = "auto"
    reaching_def_edges: int = 0
    cpg_json: dict[str, Any] = Field(default_factory=dict)
    taint_paths: list[list[dict[str, Any]]] = Field(default_factory=list)
    source_code: str = ""
    modified_lines: list[int] = Field(default_factory=list)
    diff_snippet: str = ""


class AttentionNode(BaseModel):
    """Explainability hint from FastVulnGNN's learned attention pooling layer."""

    node_id: int | str | None = None
    label: str = "UNKNOWN"
    line_number: int | None = None
    code: str = ""
    weight: float = 0.0


class GNNCandidate(BaseModel):
    """A FastVulnGNN-scored intra-procedural function candidate produced in Stage 3."""

    candidate_id: str
    file_path: str
    function_name: str
    full_name: str
    start_line: int
    end_line: int
    vuln_prob: float = Field(ge=0.0, le=1.0)
    num_nodes: int
    num_edges: int
    was_sliced: bool = False
    was_truncated: bool = False
    reaching_def_edges: int = 0
    top_attention_nodes: list[AttentionNode] = Field(default_factory=list)
    taint_paths: list[list[dict[str, Any]]] = Field(default_factory=list)
    source_code: str = ""
    diff_snippet: str = ""
    modified_lines: list[int] = Field(default_factory=list)
    is_mock_score: bool = False


class GNNFunctionScore(BaseModel):
    """Compact per-function FastVulnGNN score summary stored in AnalysisReport."""

    file_path: str
    function_name: str
    start_line: int
    end_line: int
    vuln_prob: float
    num_nodes: int
    num_edges: int
    flagged: bool
    was_sliced: bool = False


class EngineeredContext(BaseModel):
    """Token-budgeted, GNN-ranked context bundle forwarded to Gemini in Stage 4."""

    pr_summary: str
    selected_candidates: list[GNNCandidate] = Field(default_factory=list)
    dropped_candidate_count: int = 0
    prompt_text: str


class ToolCallTrace(BaseModel):
    """Audit log entry for each Joern/repo tool call made by Gemini in Stage 4."""

    turn: int
    tool_name: str
    arguments: dict[str, object] = Field(default_factory=dict)
    result_preview: str = ""
    ok: bool = True


class Finding(BaseModel):
    """A verified security finding produced by the Gemini agent."""

    title: str
    severity: Severity
    cwe_id: str = Field(description="CWE identifier, e.g. CWE-120")
    confidence: Literal["low", "medium", "high"] = "medium"
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    vulnerable_function: str = ""
    explanation: str
    dataflow_summary: str = ""
    remediation_notes: str = ""
    suggested_patch: str = Field(
        default="",
        description="Drop-in replacement lines for start_line..end_line (no ``` fences).",
    )
    related_candidate_ids: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_line_range(self) -> Self:
        if self.end_line < self.start_line:
            raise ValueError(
                f"end_line ({self.end_line}) must be greater than or equal to start_line ({self.start_line})"
            )
        return self


class AnalysisReport(BaseModel):
    """End-to-end report emitted by GraphNinja v0.2.0 and posted to the GitHub PR."""

    pipeline_mode: str = "experimental-intra-fastvulngnn"
    base_sha: str
    head_sha: str
    model: str
    cpp_files_indexed: int
    changed_cpp_files: int
    functions_extracted: int = 0
    gnn_flagged_count: int = 0
    gnn_candidates_analyzed: int = 0
    gnn_threshold: float = 0.50
    gnn_scores: list[GNNFunctionScore] = Field(default_factory=list)
    agent_turns_used: int = 0
    prompt_tokens: int = 0
    output_tokens: int = 0
    tool_calls: list[ToolCallTrace] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    executive_summary: str = ""

    @property
    def highest_severity(self) -> Severity:
        if not self.findings:
            return Severity.NONE
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def should_fail(self, threshold: Severity) -> bool:
        if threshold == Severity.NONE:
            return False
        return self.highest_severity.rank >= threshold.rank
