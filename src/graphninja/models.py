"""Core domain models shared across all five GraphNinja pipeline stages."""

from __future__ import annotations

from pathlib import Path
from typing import Literal, Self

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


class PRDiffContext(BaseModel):
    """Parsed PR diff metadata for Stage 2 and Stage 5."""

    base_sha: str
    head_sha: str
    changed_files: list[ChangedFile] = Field(default_factory=list)

    @property
    def file_paths(self) -> list[str]:
        return [f.path for f in self.changed_files if f.status != "deleted"]

    def is_line_in_diff(self, file_path: str, line: int, margin: int = 0) -> bool:
        normalized = file_path.replace("\\", "/").lstrip("./")
        for cf in self.changed_files:
            cf_norm = cf.path.replace("\\", "/").lstrip("./")
            if (
                cf_norm == normalized
                or cf_norm.endswith(f"/{normalized}")
                or normalized.endswith(f"/{cf_norm}")
            ):
                return cf.touches_line(line, margin=margin)
        return False


class CPGBuildResult(BaseModel):
    """Output artifact metadata from Stage 1 (full codebase CPG build)."""

    cpg_path: Path
    source_root: Path
    cpp_file_count: int
    build_seconds: float


class TaintStep(BaseModel):
    """A single node along an inter-procedural Joern dataflow path."""

    file: str
    line: int
    method: str
    code: str
    label: str = ""


class TaintSlice(BaseModel):
    """A PR-relevant taint flow slice extracted from Joern in Stage 2."""

    slice_id: str
    category: str = Field(
        description="Vulnerability family, e.g. Buffer Overflow, Command Injection"
    )
    cwe_hint: str = Field(default="CWE-20")
    source_name: str
    sink_name: str
    sink_file: str
    sink_line: int
    sink_method: str
    touches_pr_diff: bool = True
    risk_score: float = Field(default=0.5, ge=0.0, le=1.0)
    steps: list[TaintStep] = Field(default_factory=list)
    enclosing_code: str = ""


class EngineeredContext(BaseModel):
    """Token-budgeted, ranked context bundle forwarded to Gemini in Stage 3."""

    pr_summary: str
    selected_slices: list[TaintSlice] = Field(default_factory=list)
    dropped_slice_count: int = 0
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
    related_slice_ids: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_line_range(self) -> Self:
        if self.end_line < self.start_line:
            raise ValueError(
                f"end_line ({self.end_line}) must be greater than or equal to start_line ({self.start_line})"
            )
        return self


class AnalysisReport(BaseModel):
    """End-to-end report emitted by GraphNinja and posted to the GitHub PR."""

    base_sha: str
    head_sha: str
    model: str
    cpp_files_indexed: int
    changed_cpp_files: int
    taint_slices_found: int
    taint_slices_analyzed: int
    agent_turns_used: int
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
