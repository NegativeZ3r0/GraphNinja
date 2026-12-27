"""Configuration models for GraphNinja CLI and GitHub Action execution."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Final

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

    # Joern CPG & server settings
    joern_parse_bin: str = Field(default="joern-parse")
    joern_bin: str = Field(default="joern")
    joern_java_opts: str = Field(default="-Xmx4g")
    joern_server_host: str = Field(default="127.0.0.1")
    joern_server_port: int = Field(default=0, ge=0, le=65535)
    joern_parse_timeout_s: int = Field(default=600, ge=30, le=3600)
    joern_startup_timeout_s: int = Field(default=120, ge=10, le=600)
    joern_query_timeout_s: int = Field(default=90, ge=5, le=600)

    # Slicing & context engineering budgets
    max_slices: int = Field(default=25, ge=1, le=200)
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

    @property
    def resolved_work_dir(self) -> Path:
        if self.work_dir.is_absolute():
            return self.work_dir
        return self.repo_path / self.work_dir
