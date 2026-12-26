"""Stage 4: Streamlined 3-tool Joern CPG + repository registry exposed to Google Gemini."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from google.genai import types

from graphninja.joern.queries import (
    build_find_references_query,
    build_inspect_symbol_query,
)

_MAX_TOOL_RESPONSE_CHARS = 8_000


class QueryExecutor(Protocol):
    """Protocol satisfied by JoernSession (or a test double)."""

    def query_json(self, cpgql: str) -> dict[str, Any]: ...


class JoernToolRegistry:
    """Exposes 3 familiar, token-efficient tools backed by the live Joern CPG and repo checkout."""

    def __init__(self, session: QueryExecutor, repo_path: Path) -> None:
        self._session = session
        self._repo_path = repo_path.resolve()
        self._handlers: dict[str, Callable[..., dict[str, Any]]] = {
            "inspect_symbol": self.inspect_symbol,
            "find_references": self.find_references,
            "read_file": self.read_file,
        }

    def gemini_tool(self) -> types.Tool:
        """Return compact Gemini function declarations for the 3 core tools."""
        declarations = [
            types.FunctionDeclaration(
                name="inspect_symbol",
                description=(
                    "Inspect a C/C++ function, struct, or class using the Joern CPG. "
                    "Returns its definition, struct member types/buffer sizes, callers, callees, "
                    "and branch/bounds-check conditions in one call."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "name": types.Schema(
                            type=types.Type.STRING,
                            description="Function, struct, or class name (exact or regex).",
                        ),
                        "file_hint": types.Schema(
                            type=types.Type.STRING,
                            description="Optional filename suffix to disambiguate overloads.",
                        ),
                    },
                    required=["name"],
                ),
            ),
            types.FunctionDeclaration(
                name="find_references",
                description=(
                    "Find all call sites and uses of a function or variable across the CPG. "
                    "Optionally set `trace_to_sink` to trace dataflow paths from "
                    "`symbol` to a sink function/variable."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "symbol": types.Schema(
                            type=types.Type.STRING,
                            description="Function, parameter, or variable name (exact or regex).",
                        ),
                        "trace_to_sink": types.Schema(
                            type=types.Type.STRING,
                            description="Optional sink function/identifier regex to trace dataflow into.",
                        ),
                    },
                    required=["symbol"],
                ),
            ),
            types.FunctionDeclaration(
                name="read_file",
                description=(
                    "Read numbered source lines from a repository file (max 100 lines per call). "
                    "Use when checking exact patch lines, headers, or macros."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "path": types.Schema(
                            type=types.Type.STRING,
                            description="Repo-relative path, e.g. 'include/packet.h'.",
                        ),
                        "start_line": types.Schema(
                            type=types.Type.INTEGER,
                            description="1-based inclusive start line.",
                        ),
                        "end_line": types.Schema(
                            type=types.Type.INTEGER,
                            description="1-based inclusive end line.",
                        ),
                    },
                    required=["path", "start_line", "end_line"],
                ),
            ),
        ]
        return types.Tool(function_declarations=declarations)

    def dispatch(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Execute a tool call by name and return a token-bounded JSON-serializable dict."""
        handler = self._handlers.get(name)
        if handler is None:
            return {"error": f"Unknown tool: {name}"}
        try:
            result = handler(**args)
        except Exception as exc:
            return {"error": f"Tool `{name}` failed: {exc}"}

        serialized = json.dumps(result, default=str)
        if len(serialized) > _MAX_TOOL_RESPONSE_CHARS:
            return {
                "truncated": True,
                "preview": serialized[:_MAX_TOOL_RESPONSE_CHARS] + "...(truncated)",
            }
        return result

    def inspect_symbol(self, name: str, file_hint: str | None = None) -> dict[str, Any]:
        return self._session.query_json(
            build_inspect_symbol_query(name=name, file_hint=file_hint)
        )

    def find_references(
        self,
        symbol: str,
        trace_to_sink: str | None = None,
    ) -> dict[str, Any]:
        return self._session.query_json(
            build_find_references_query(symbol=symbol, trace_to_sink=trace_to_sink)
        )

    def read_file(self, path: str, start_line: int, end_line: int) -> dict[str, Any]:
        target = (self._repo_path / path.lstrip("/")).resolve()
        try:
            target.relative_to(self._repo_path)
        except ValueError:
            return {"error": f"Path escapes repository root: {path}"}
        if not target.is_file():
            return {"error": f"File not found: {path}"}

        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, int(start_line))
        end = min(len(lines), max(start, int(end_line)), start + 99)
        numbered = "\n".join(
            f"{idx:>4}: {lines[idx - 1]}" for idx in range(start, end + 1)
        )
        return {
            "path": target.relative_to(self._repo_path).as_posix(),
            "start_line": start,
            "end_line": end,
            "total_lines": len(lines),
            "content": numbered,
        }
