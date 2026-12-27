"""Stages 3 & 4: Google Gemini agentic SAST reviewer with Joern CPG tool calling."""

from __future__ import annotations

import json
import random
import re
import time
from typing import Any

import httpx
from google import genai
from google.genai import types
from pydantic import BaseModel, Field
from rich.console import Console

from graphninja.config import GraphNinjaSettings
from graphninja.llm.tools import JoernToolRegistry
from graphninja.models import EngineeredContext, Finding, ToolCallTrace

_console = Console()
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_RETRYABLE_MARKERS = (
    "503",
    "UNAVAILABLE",
    "429",
    "RESOURCE_EXHAUSTED",
    "DEADLINE_EXCEEDED",
)
_REFUSAL_MARKERS = (
    "i cannot fulfill",
    "i can't fulfill",
    "unable to fulfill",
    "cannot assist with",
    "cannot analyze the provided code",
)


def _looks_like_refusal(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _REFUSAL_MARKERS)


def _is_retryable_llm_error(exc: Exception) -> bool:
    """Return True for transient Gemini API capacity, rate-limit, or timeout errors."""
    if isinstance(exc, (TimeoutError, httpx.TimeoutException, httpx.ConnectError)):
        return True
    code = getattr(exc, "code", None)
    if isinstance(code, int) and code in _RETRYABLE_STATUS_CODES:
        return True
    status = str(getattr(exc, "status", "") or "").upper()
    if any(marker in status for marker in _RETRYABLE_MARKERS):
        return True
    message = str(exc).upper()
    return any(marker in message for marker in _RETRYABLE_MARKERS)


def _extract_token_usage(response: Any) -> tuple[int, int]:
    """Safely extract (prompt_tokens, output_tokens) from a Gemini response object."""
    usage = getattr(response, "usage_metadata", None)
    if usage is None:
        return 0, 0
    prompt_tokens = int(getattr(usage, "prompt_token_count", 0) or 0)
    output_tokens = int(getattr(usage, "candidates_token_count", 0) or 0)
    return prompt_tokens, output_tokens


SYSTEM_INSTRUCTION = """\
You are GraphNinja, a defensive CI/CD pull-request code review assistant helping repository
maintainers improve C/C++ memory safety and code quality. You are reviewing the maintainers' own
pull request diff alongside static dataflow paths from a Joern Code Property Graph (CPG).

Do NOT write exploits or attack payloads. Only perform defensive code review and suggest safe
C/C++ fixes (bounds checks, safe standard library APIs, proper input validation, null checks).

Workflow:
1. Review the PR diff hunks and the Joern dataflow traces provided.
2. Use the 3 read-only tools sparingly and batch independent calls in the same turn:
   - `inspect_symbol(name, file_hint)`: get a function's source, callers, callees, and bounds/guard
     checks—or a struct/class's member sizes—in a single CPG query.
   - `find_references(symbol, trace_to_sink)`: find cross-file call sites/uses and optionally trace
     inter-procedural dataflow to a sink.
   - `read_file(path, start_line, end_line)`: read exact source lines when drafting a patch.
3. Ignore false positives where existing checks already handle the edge case safely.
4. When finished, output ONLY a valid JSON object matching this schema:
{
  "executive_summary": "2-3 sentence defensive code review summary of this PR.",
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
      "explanation": "Concise technical explanation of the missing safety check or unsafe API usage.",
      "dataflow_summary": "input -> intermediate -> call site",
      "remediation_notes": "Why the suggested patch makes this code safer.",
      "suggested_patch": "Exact replacement C/C++ lines for start_line..end_line (NO markdown fences).",
      "related_slice_ids": ["slice-1"]
    }
  ]
}
If no safety issues are found, return `{"executive_summary": "...", "findings": []}`.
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
    prompt_tokens: int = 0
    output_tokens: int = 0


def parse_agent_json(raw_text: str) -> _AgentOutputSchema:
    """Parse Gemini's final JSON response, tolerating optional markdown fences or prose wrappers."""
    text = raw_text.strip()
    if not text:
        raise ValueError("Model returned empty text instead of JSON.")

    match = _JSON_BLOCK_RE.search(text)
    if match:
        candidate = match.group(1).strip()
    else:
        first_brace = text.find("{")
        last_brace = text.rfind("}")
        if first_brace == -1 or last_brace <= first_brace:
            raise ValueError(
                f"Model response did not contain a JSON object. Preview: {text[:400]!r}"
            )
        candidate = text[first_brace : last_brace + 1]

    try:
        data = json.loads(candidate)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Failed to decode model JSON ({exc}). Preview: {candidate[:400]!r}"
        ) from exc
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
            self._client = genai.Client(
                api_key=settings.gemini_api_key,
                http_options=types.HttpOptions(
                    timeout=settings.llm_request_timeout_s * 1000
                ),
            )

    def _candidate_models(self) -> list[str]:
        ordered = [self._settings.gemini_model, *self._settings.gemini_fallback_models]
        return list(dict.fromkeys(m.strip() for m in ordered if m.strip()))

    def _generate_with_retry(
        self,
        contents: list[types.Content],
        config: types.GenerateContentConfig,
    ) -> Any:
        models = self._candidate_models()
        last_exc: Exception | None = None

        for model_idx, model_name in enumerate(models):
            for attempt in range(self._settings.llm_max_retries + 1):
                try:
                    return self._client.models.generate_content(
                        model=model_name,
                        contents=contents,
                        config=config,
                    )
                except Exception as exc:
                    if not _is_retryable_llm_error(exc):
                        raise
                    last_exc = exc
                    if attempt >= self._settings.llm_max_retries:
                        break
                    base = self._settings.llm_retry_base_delay_s * (2**attempt)
                    delay = min(self._settings.llm_retry_max_delay_s, base)
                    delay += random.uniform(0.0, min(1.0, delay * 0.25))
                    _console.print(
                        f"  [yellow]Gemini `{model_name}` hit transient error "
                        f"({attempt + 1}/{self._settings.llm_max_retries + 1}); "
                        f"retrying in {delay:.1f}s...[/yellow]"
                    )
                    time.sleep(delay)

            if model_idx + 1 < len(models):
                _console.print(
                    f"  [yellow]Switching from `{model_name}` to fallback model "
                    f"`{models[model_idx + 1]}`...[/yellow]"
                )

        assert last_exc is not None
        raise last_exc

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
        prompt_tokens = 0
        output_tokens = 0
        final_text = ""

        for turn in range(1, self._settings.max_agent_turns + 1):
            turns_used = turn
            turn_start = time.monotonic()
            _console.print(
                f"  [dim]Turn {turn}/{self._settings.max_agent_turns}: waiting on Gemini...[/dim]"
            )
            response = self._generate_with_retry(
                contents=history,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_INSTRUCTION,
                    tools=[gemini_tool],
                    temperature=self._settings.llm_temperature,
                    automatic_function_calling=types.AutomaticFunctionCallingConfig(
                        disable=True
                    ),
                ),
            )
            p_tok, o_tok = _extract_token_usage(response)
            prompt_tokens += p_tok
            output_tokens += o_tok

            function_calls = list(response.function_calls or [])
            _console.print(
                f"  [dim]Turn {turn} responded in {time.monotonic() - turn_start:.1f}s "
                f"({len(function_calls)} tool call(s)).[/dim]"
            )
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
                t0 = time.monotonic()
                _console.print(
                    f"    [cyan]-> {tool_name}[/cyan]({json.dumps(tool_args, default=str)[:120]})"
                )
                result = self._registry.dispatch(tool_name, tool_args)
                ok = "error" not in result
                status_label = "ok" if ok else "error"
                _console.print(
                    f"    [dim]<- {tool_name} [{status_label}] in {time.monotonic() - t0:.1f}s[/dim]"
                )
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

            history.append(types.Content(role="user", parts=response_parts))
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
            final_resp = self._generate_with_retry(
                contents=history,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_INSTRUCTION,
                    temperature=self._settings.llm_temperature,
                    response_mime_type="application/json",
                ),
            )
            p_tok, o_tok = _extract_token_usage(final_resp)
            prompt_tokens += p_tok
            output_tokens += o_tok
            final_text = final_resp.text or ""
            turns_used += 1

        if not final_text.strip():
            return AgentResult(
                executive_summary="No security findings were returned by the model.",
                findings=[],
                turns_used=turns_used,
                tool_calls=traces,
                prompt_tokens=prompt_tokens,
                output_tokens=output_tokens,
            )

        if _looks_like_refusal(final_text):
            _console.print(
                f"  [yellow]Model `{self._settings.gemini_model}` declined to review this batch; "
                "returning inconclusive report instead of crashing.[/yellow]"
            )
            return AgentResult(
                executive_summary=(
                    f"Automated review was skipped because the model declined the request. "
                    f"Raw response: {final_text.strip()[:300]}"
                ),
                findings=[],
                turns_used=turns_used,
                tool_calls=traces,
                prompt_tokens=prompt_tokens,
                output_tokens=output_tokens,
            )

        try:
            parsed = parse_agent_json(final_text)
        except ValueError as parse_exc:
            _console.print(
                f"  [yellow]Model returned non-JSON output ({parse_exc}); "
                "requesting JSON repair pass...[/yellow]"
            )
            history.append(
                types.Content(
                    role="model", parts=[types.Part.from_text(text=final_text)]
                )
            )
            history.append(
                types.Content(
                    role="user",
                    parts=[
                        types.Part.from_text(
                            text=(
                                "Your previous reply was not valid JSON matching the required schema. "
                                "Convert your analysis into ONLY a valid JSON object with keys "
                                "`executive_summary` and `findings`."
                            )
                        )
                    ],
                )
            )
            repair_resp = self._generate_with_retry(
                contents=history,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_INSTRUCTION,
                    temperature=0.0,
                    response_mime_type="application/json",
                ),
            )
            p_tok, o_tok = _extract_token_usage(repair_resp)
            prompt_tokens += p_tok
            output_tokens += o_tok
            turns_used += 1
            try:
                parsed = parse_agent_json(repair_resp.text or "")
            except ValueError as repair_exc:
                _console.print(
                    f"  [yellow]JSON repair pass also failed ({repair_exc}); "
                    "returning inconclusive report instead of crashing.[/yellow]"
                )
                return AgentResult(
                    executive_summary=(
                        "Automated review completed, but the model output could not be parsed "
                        "into the required JSON schema after a repair pass."
                    ),
                    findings=[],
                    turns_used=turns_used,
                    tool_calls=traces,
                    prompt_tokens=prompt_tokens,
                    output_tokens=output_tokens,
                )

        return AgentResult(
            executive_summary=parsed.executive_summary,
            findings=parsed.findings,
            turns_used=turns_used,
            tool_calls=traces,
            prompt_tokens=prompt_tokens,
            output_tokens=output_tokens,
        )
