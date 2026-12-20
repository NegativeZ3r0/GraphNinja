"""Tests for Stages 3 & 4 Gemini agentic tool-calling loop."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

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
                        "members": [{"name": "payload", "type": "char[64]", "code": "char payload[64]"}],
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
            fc = SimpleNamespace(name="joern_get_type_definition", args={"type_name": "PacketHeader"})
            model_content = types.Content(
                role="model",
                parts=[
                    types.Part.from_function_call(
                        name="joern_get_type_definition",
                        args={"type_name": "PacketHeader"},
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
                    "suggested_patch": "    std::snprintf(out->payload, sizeof(out->payload), \"%s\", raw_input);",
                    "related_slice_ids": ["slice-1"],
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
    settings = GraphNinjaSettings(repo_path=tmp_path, gemini_api_key="test-key", max_agent_turns=5)
    agent = GeminiSecurityAgent(settings=settings, tool_registry=registry, client=fake_client)

    ctx = EngineeredContext(pr_summary="test", prompt_text="Analyze this PR.")
    result = agent.analyze(ctx)

    assert result.turns_used == 2
    assert len(result.tool_calls) == 1
    assert result.tool_calls[0].tool_name == "joern_get_type_definition"
    assert result.tool_calls[0].ok is True
    assert len(result.findings) == 1
    assert result.findings[0].severity == Severity.HIGH
    assert result.findings[0].cwe_id == "CWE-120"
