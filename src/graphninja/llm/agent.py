"""Stages 3 & 4: Google Gemini agentic SAST reviewer with Joern CPG tool calling."""

from __future__ import annotations

import json
import re
from typing import Any

from google import genai
from google.genai import types
from pydantic import BaseModel, Field

from graphninja.config import GraphNinjaSettings
from graphninja.llm.tools import JoernToolRegistry
from graphninja.models import EngineeredContext, Finding, ToolCallTrace

SYSTEM_INSTRUCTION = """\
You are GraphNinja, an elite C/C++ application security engineer performing static analysis on a
pull request using a live Joern Code Property Graph (CPG).

Your mission:
1. Analyze the provided PR diff hunks and Joern inter-procedural taint slices.
2. Actively call the provided Joern CPG tools (`joern_get_call_graph`, `joern_get_method_source`,
   `joern_get_type_definition`, `joern_trace_dataflow`, `joern_get_symbol_references`,
   `joern_get_control_structures`) and `repo_read_lines` whenever you need to verify buffer sizes,
   caller constraints, sanitization, or exact source lines before deciding.
3. Eliminate false positives rigorously. Only report vulnerabilities that are genuinely exploitable
   or represent real memory/command/injection/logic safety bugs.
4. When you have finished exploring, output ONLY a valid JSON object matching this schema:
{
  "executive_summary": "2-3 sentence summary of the security posture of this PR.",
  "findings": [
    {
      "title": "Short descriptive title",
      "severity": "critical|high|medium|low",
      "cwe_id": "CWE-120",
      "confidence": "high|medium|low",
      "file_path": "repo-relative/path.cpp",
      "start_line": 42,
      "end_line": 44,
      "vulnerable_function": "parse_packet",
      "explanation": "Clear technical root-cause explanation grounded in the CPG trace.",
      "dataflow_summary": "source -> intermediate -> sink",
      "remediation_notes": "Why the suggested patch eliminates the vulnerability.",
      "suggested_patch": "Exact replacement C/C++ lines for start_line..end_line (NO markdown fences).",
      "related_slice_ids": ["slice-1"]
    }
  ]
}
If no confirmed vulnerabilities exist, return `{"executive_summary": "...", "findings": []}`.
"""

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*\})\s*```", re.DOTALL)


class _AgentOutputSchema(BaseModel):
    executive_summary: str = ""
    findings: list[Finding] = Field(default_factory=list)


class AgentResult(BaseModel):
    """Structured return object from the Gemini multi-turn agentic session."""

    executive_summary: str = ""
    findings: list[Finding] = Field(default_factory=list)
    turns_used: int = 0
    tool_calls: list[ToolCallTrace] = Field(default_factory=list)


def parse_agent_json(raw_text: str) -> _AgentOutputSchema:
    """Parse Gemini's final JSON response, tolerating optional markdown fences."""
    text = raw_text.strip()
    match = _JSON_BLOCK_RE.search(text)
    if match:
        text = match.group(1).strip()
    else:
        first_brace = text.find("{")
        last_brace = text.rfind("}")
        if first_brace != -1 and last_brace > first_brace:
            text = text[first_brace : last_brace + 1]

    data = json.loads(text)
    return _AgentOutputSchema.model_validate(data)


class GeminiSecurityAgent:
    """Multi-turn Google Gemini SAST agent equipped with Joern CPG tools."""

    def __init__(
        self,
        settings: GraphNinjaSettings,
        tool_registry: JoernToolRegistry,
        client: Any | None = None,
    ) -> None:
        self._settings = settings
        self._registry = tool_registry
        if client is not None:
            self._client = client
        else:
            if not settings.gemini_api_key:
                raise ValueError(
                    "GEMINI_API_KEY / GRAPHNINJA_GEMINI_API_KEY is required to run the LLM agent."
                )
            self._client = genai.Client(api_key=settings.gemini_api_key)

    def analyze(self, context: EngineeredContext) -> AgentResult:
        """Run the bounded tool-calling loop and return verified security findings."""
        gemini_tool = self._registry.gemini_tool()
        history: list[types.Content] = [
            types.Content(
                role="user",
                parts=[types.Part.from_text(text=context.prompt_text)],
            )
        ]

        traces: list[ToolCallTrace] = []
        turns_used = 0
        final_text = ""

        for turn in range(1, self._settings.max_agent_turns + 1):
            turns_used = turn
            response = self._client.models.generate_content(
                model=self._settings.gemini_model,
                contents=history,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_INSTRUCTION,
                    tools=[gemini_tool],
                    temperature=self._settings.llm_temperature,
                    automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
                ),
            )

            function_calls = list(response.function_calls or [])
            if not function_calls:
                final_text = response.text or ""
                break

            # Preserve the exact model turn (including thoughts and function_call parts)
            if response.candidates and response.candidates[0].content is not None:
                history.append(response.candidates[0].content)

            response_parts: list[types.Part] = []
            for fc in function_calls:
                tool_name = str(fc.name)
                tool_args = dict(fc.args or {})
                result = self._registry.dispatch(tool_name, tool_args)
                ok = "error" not in result
                traces.append(
                    ToolCallTrace(
                        turn=turn,
                        tool_name=tool_name,
                        arguments=tool_args,
                        result_preview=json.dumps(result, default=str)[:300],
                        ok=ok,
                    )
                )
                response_parts.append(
                    types.Part.from_function_response(
                        name=tool_name,
                        response=result,
                    )
                )

            history.append(types.Content(role="tool", parts=response_parts))
        else:
            # Turn budget exhausted — request a final structured JSON synthesis without tools
            history.append(
                types.Content(
                    role="user",
                    parts=[
                        types.Part.from_text(
                            text=(
                                "Tool budget reached. Produce the final JSON report now using all "
                                "evidence gathered so far."
                            )
                        )
                    ],
                )
            )
            final_resp = self._client.models.generate_content(
                model=self._settings.gemini_model,
                contents=history,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_INSTRUCTION,
                    temperature=self._settings.llm_temperature,
                    response_mime_type="application/json",
                ),
            )
            final_text = final_resp.text or ""
            turns_used += 1

        if not final_text.strip():
            return AgentResult(
                executive_summary="No security findings were returned by the model.",
                findings=[],
                turns_used=turns_used,
                tool_calls=traces,
            )

        parsed = parse_agent_json(final_text)
        return AgentResult(
            executive_summary=parsed.executive_summary,
            findings=parsed.findings,
            turns_used=turns_used,
            tool_calls=traces,
        )
