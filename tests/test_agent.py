"""Tests for Stages 3 & 4 Gemini agentic tool-calling loop."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from google.genai import types

from graphninja.config import GraphNinjaSettings, Severity
from graphninja.llm.agent import GeminiSecurityAgent
from graphninja.llm.tools import JoernToolRegistry
from graphninja.models import EngineeredContext


class _FakeJoernSession:
    def query_json(self, cpgql: str) -> dict[str, Any]:
        if "typeDecl" in cpgql:
            return {
                "types": [
                    {
                        "name": "PacketHeader",
                        "members": [
                            {
                                "name": "payload",
                                "type": "char[64]",
                                "code": "char payload[64]",
                            }
                        ],
                    }
                ]
            }
        return {"ok": True}


class _FakeModelsAPI:
    def __init__(self) -> None:
        self.calls = 0

    def generate_content(self, **_: Any) -> Any:
        self.calls += 1
        if self.calls == 1:
            fc = SimpleNamespace(name="inspect_symbol", args={"name": "PacketHeader"})
            model_content = types.Content(
                role="model",
                parts=[
                    types.Part.from_function_call(
                        name="inspect_symbol",
                        args={"name": "PacketHeader"},
                    )
                ],
            )
            return SimpleNamespace(
                function_calls=[fc],
                candidates=[SimpleNamespace(content=model_content)],
                text="",
            )

        final_payload = {
            "executive_summary": "Found one high-severity stack buffer overflow.",
            "findings": [
                {
                    "title": "Unbounded strcpy into fixed 64-byte PacketHeader::payload",
                    "severity": "high",
                    "cwe_id": "CWE-120",
                    "confidence": "high",
                    "file_path": "src/parser.cpp",
                    "start_line": 12,
                    "end_line": 12,
                    "vulnerable_function": "parse_packet",
                    "explanation": "Untrusted argv[1] flows into strcpy targeting char payload[64].",
                    "dataflow_summary": "main(argv[1]) -> parse_packet(raw_input) -> strcpy(out->payload)",
                    "remediation_notes": "Use bounded copy with null termination.",
                    "suggested_patch": '    std::snprintf(out->payload, sizeof(out->payload), "%s", raw_input);',
                    "related_candidate_ids": ["gnn-1"],
                }
            ],
        }
        return SimpleNamespace(
            function_calls=[],
            candidates=[],
            text=json.dumps(final_payload),
        )


def test_gemini_agent_executes_joern_tool_and_returns_finding(tmp_path: Path) -> None:
    registry = JoernToolRegistry(session=_FakeJoernSession(), repo_path=tmp_path)
    fake_client = SimpleNamespace(models=_FakeModelsAPI())
    settings = GraphNinjaSettings(
        repo_path=tmp_path, gemini_api_key="test-key", max_agent_turns=5
    )
    agent = GeminiSecurityAgent(
        settings=settings, tool_registry=registry, client=fake_client
    )

    ctx = EngineeredContext(pr_summary="test", prompt_text="Analyze this PR.")
    result = agent.analyze(ctx)

    assert result.turns_used == 2
    assert len(result.tool_calls) == 1
    assert result.tool_calls[0].tool_name == "inspect_symbol"
    assert result.tool_calls[0].ok is True
    assert len(result.findings) == 1
    assert result.findings[0].severity == Severity.HIGH
    assert result.findings[0].cwe_id == "CWE-120"


class _Transient503Error(Exception):
    code = 503
    status = "UNAVAILABLE"


class _FlakyModelsAPI:
    def __init__(self) -> None:
        self.models_tried: list[str] = []

    def generate_content(self, model: str, **_: Any) -> Any:
        self.models_tried.append(model)
        if model == "gemini-4-hydrogen":
            raise _Transient503Error("503 UNAVAILABLE: high demand")
        return SimpleNamespace(
            function_calls=[],
            candidates=[],
            text=json.dumps(
                {"executive_summary": "Fallback succeeded.", "findings": []}
            ),
        )


def test_gemini_agent_retries_503_and_falls_back_to_secondary_model(
    tmp_path: Path,
) -> None:
    registry = JoernToolRegistry(session=_FakeJoernSession(), repo_path=tmp_path)
    flaky = _FlakyModelsAPI()
    fake_client = SimpleNamespace(models=flaky)
    settings = GraphNinjaSettings(
        repo_path=tmp_path,
        gemini_api_key="test-key",
        gemini_model="gemini-4-hydrogen",
        gemini_fallback_models=("gemini-3.8-flash",),
        llm_max_retries=1,
        llm_retry_base_delay_s=0.1,
        llm_retry_max_delay_s=1.0,
    )
    agent = GeminiSecurityAgent(
        settings=settings, tool_registry=registry, client=fake_client
    )
    result = agent.analyze(EngineeredContext(pr_summary="test", prompt_text="Check."))

    assert result.executive_summary == "Fallback succeeded."
    assert flaky.models_tried == [
        "gemini-4-hydrogen",
        "gemini-4-hydrogen",
        "gemini-3.8-flash",
    ]


class _ProseThenJsonModelsAPI:
    def __init__(self) -> None:
        self.calls = 0

    def generate_content(self, **_: Any) -> Any:
        self.calls += 1
        if self.calls == 1:
            return SimpleNamespace(
                function_calls=[],
                candidates=[],
                text="I reviewed the diff and found no exploitable issues.",
            )
        return SimpleNamespace(
            function_calls=[],
            candidates=[],
            text=json.dumps(
                {"executive_summary": "No exploitable issues found.", "findings": []}
            ),
        )


def test_gemini_agent_repairs_non_json_final_response(tmp_path: Path) -> None:
    registry = JoernToolRegistry(session=_FakeJoernSession(), repo_path=tmp_path)
    fake_client = SimpleNamespace(models=_ProseThenJsonModelsAPI())
    settings = GraphNinjaSettings(repo_path=tmp_path, gemini_api_key="test-key")
    agent = GeminiSecurityAgent(
        settings=settings, tool_registry=registry, client=fake_client
    )

    result = agent.analyze(EngineeredContext(pr_summary="test", prompt_text="Check."))
    assert result.turns_used == 2
    assert result.executive_summary == "No exploitable issues found."
    assert result.findings == []


class _RefusalModelsAPI:
    def generate_content(self, **_: Any) -> Any:
        return SimpleNamespace(
            function_calls=[],
            candidates=[],
            text=(
                "Sorry, I cannot fulfill your request to analyze the provided code snippets "
                "for security vulnerabilities."
            ),
        )


def test_gemini_agent_handles_refusal_gracefully(tmp_path: Path) -> None:
    registry = JoernToolRegistry(session=_FakeJoernSession(), repo_path=tmp_path)
    fake_client = SimpleNamespace(models=_RefusalModelsAPI())
    settings = GraphNinjaSettings(repo_path=tmp_path, gemini_api_key="test-key")
    agent = GeminiSecurityAgent(
        settings=settings, tool_registry=registry, client=fake_client
    )

    result = agent.analyze(
        EngineeredContext(pr_summary="test", prompt_text="Review PR.")
    )
    assert result.turns_used == 1
    assert result.findings == []
    assert "skipped" in result.executive_summary.lower()


def test_agent_tracks_token_usage_and_survives_failed_json_repair(
    tmp_path: Path,
) -> None:
    class _BrokenJSONModelsAPI:
        def generate_content(self, **_: Any) -> Any:
            return SimpleNamespace(
                function_calls=[],
                candidates=[],
                text="not valid json at all",
                usage_metadata=SimpleNamespace(
                    prompt_token_count=120,
                    candidates_token_count=30,
                ),
            )

    settings = GraphNinjaSettings(
        repo_path=tmp_path,
        gemini_api_key="test-key",
        max_agent_turns=3,
    )
    registry = JoernToolRegistry(session=_FakeJoernSession(), repo_path=tmp_path)
    agent = GeminiSecurityAgent(
        settings=settings,
        tool_registry=registry,
        client=SimpleNamespace(models=_BrokenJSONModelsAPI()),
    )
    result = agent.analyze(
        EngineeredContext(pr_summary="test", prompt_text="review this diff")
    )

    assert result.findings == []
    assert "could not be parsed" in result.executive_summary.lower()
    assert result.prompt_tokens == 240
    assert result.output_tokens == 60


def test_gemini_agent_retries_read_timeout_and_falls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("graphninja.llm.agent.time.sleep", lambda _s: None)
    models_tried: list[str] = []

    class _TimeoutModelsAPI:
        def generate_content(self, model: str, **_: Any) -> Any:
            models_tried.append(model)
            if model == "gemini-4-hydrogen":
                raise httpx.ReadTimeout("The read operation timed out")
            return SimpleNamespace(
                function_calls=[],
                candidates=[],
                text=json.dumps(
                    {
                        "executive_summary": "Recovered after read timeout.",
                        "findings": [],
                    }
                ),
            )

    registry = JoernToolRegistry(session=_FakeJoernSession(), repo_path=tmp_path)
    settings = GraphNinjaSettings(
        repo_path=tmp_path,
        gemini_api_key="test-key",
        gemini_model="gemini-4-hydrogen",
        gemini_fallback_models=("gemini-3.8-flash",),
        llm_max_retries=1,
    )
    agent = GeminiSecurityAgent(
        settings=settings,
        tool_registry=registry,
        client=SimpleNamespace(models=_TimeoutModelsAPI()),
    )

    result = agent.analyze(
        EngineeredContext(pr_summary="test", prompt_text="Analyze this PR.")
    )

    assert models_tried == [
        "gemini-4-hydrogen",
        "gemini-4-hydrogen",
        "gemini-3.8-flash",
    ]
    assert result.executive_summary == "Recovered after read timeout."
