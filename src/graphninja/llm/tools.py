"""Stage 4: Joern CPG-powered read-only tool registry exposed to Google Gemini."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from google.genai import types

from graphninja.joern.queries import (
    build_call_graph_query,
    build_control_structures_query,
    build_method_source_query,
    build_symbol_references_query,
    build_trace_dataflow_query,
    build_type_definition_query,
)
from graphninja.stages.taint_slicer import QueryExecutor

_MAX_TOOL_RESPONSE_CHARS = 12_000


class JoernToolRegistry:
    """Binds live Joern CPG queries + safe repo file reads to Gemini function declarations."""

    def __init__(self, session: QueryExecutor, repo_path: Path) -> None:
        self._session = session
        self._repo_path = repo_path.resolve()
        self._handlers: dict[str, Callable[..., dict[str, Any]]] = {
            "joern_get_call_graph": self.joern_get_call_graph,
            "joern_get_method_source": self.joern_get_method_source,
            "joern_get_type_definition": self.joern_get_type_definition,
            "joern_trace_dataflow": self.joern_trace_dataflow,
            "joern_get_symbol_references": self.joern_get_symbol_references,
            "joern_get_control_structures": self.joern_get_control_structures,
            "repo_read_lines": self.repo_read_lines,
        }

    def gemini_tool(self) -> types.Tool:
        """Return the Google GenAI Tool declaration for all Joern + repo exploration functions."""
        declarations = [
            types.FunctionDeclaration(
                name="joern_get_call_graph",
                description=(
                    "Query the whole-codebase Joern CPG for callers and/or callees of a C/C++ "
                    "function to check reachability and entry points."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "method_name": types.Schema(
                            type=types.Type.STRING,
                            description="Function or method name (exact or regex, e.g. 'parse_packet').",
                        ),
                        "direction": types.Schema(
                            type=types.Type.STRING,
                            description="One of 'callers', 'callees', or 'both'. Defaults to 'both'.",
                        ),
                        "depth": types.Schema(
                            type=types.Type.INTEGER,
                            description="Traversal depth (1 to 4). Defaults to 2.",
                        ),
                    },
                    required=["method_name"],
                ),
            ),
            types.FunctionDeclaration(
                name="joern_get_method_source",
                description=(
                    "Fetch a C/C++ function's signature, parameter types, file location, and source "
                    "code from the Joern CPG."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "method_name": types.Schema(
                            type=types.Type.STRING,
                            description="Name of the function/method to inspect.",
                        ),
                        "file_hint": types.Schema(
                            type=types.Type.STRING,
                            description="Optional filename suffix to disambiguate overloaded functions.",
                        ),
                    },
                    required=["method_name"],
                ),
            ),
            types.FunctionDeclaration(
                name="joern_get_type_definition",
                description=(
                    "Inspect a C/C++ struct, class, or union layout (members, field types, array sizes, "
                    "inheritance) from the CPG to verify buffer sizes and memory safety."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "type_name": types.Schema(
                            type=types.Type.STRING,
                            description="Struct, class, or union name (e.g. 'PacketHeader').",
                        ),
                    },
                    required=["type_name"],
                ),
            ),
            types.FunctionDeclaration(
                name="joern_trace_dataflow",
                description=(
                    "Run an on-demand inter-procedural Joern `reachableByFlows` dataflow query "
                    "between a custom source regex and sink regex."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "source_pattern": types.Schema(
                            type=types.Type.STRING,
                            description="Regex matching source call, parameter, or identifier name.",
                        ),
                        "sink_pattern": types.Schema(
                            type=types.Type.STRING,
                            description="Regex matching sink call or identifier name.",
                        ),
                        "max_flows": types.Schema(
                            type=types.Type.INTEGER,
                            description="Maximum flows to return (1 to 15). Defaults to 5.",
                        ),
                    },
                    required=["source_pattern", "sink_pattern"],
                ),
            ),
            types.FunctionDeclaration(
                name="joern_get_symbol_references",
                description=(
                    "Find all call sites and identifier references to a function, global variable, "
                    "or macro across the entire feature-branch CPG."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "symbol_name": types.Schema(
                            type=types.Type.STRING,
                            description="Function or variable name to search.",
                        ),
                        "max_results": types.Schema(
                            type=types.Type.INTEGER,
                            description="Maximum references to return (1 to 50). Defaults to 20.",
                        ),
                    },
                    required=["symbol_name"],
                ),
            ),
            types.FunctionDeclaration(
                name="joern_get_control_structures",
                description=(
                    "List `if`, `while`, `for`, and `switch` conditions inside a C/C++ function to "
                    "check whether bounds checks, null checks, or input validation guards exist."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "method_name": types.Schema(
                            type=types.Type.STRING,
                            description="Function/method name to inspect.",
                        ),
                    },
                    required=["method_name"],
                ),
            ),
            types.FunctionDeclaration(
                name="repo_read_lines",
                description=(
                    "Read exact numbered lines from a file in the feature-branch repository checkout "
                    "(useful for checking headers, macros, or preparing exact patch lines)."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "file_path": types.Schema(
                            type=types.Type.STRING,
                            description="Repo-relative path, e.g. 'include/packet.h'.",
                        ),
                        "start_line": types.Schema(
                            type=types.Type.INTEGER,
                            description="1-based inclusive start line number.",
                        ),
                        "end_line": types.Schema(
                            type=types.Type.INTEGER,
                            description="1-based inclusive end line number (max 150 lines per call).",
                        ),
                    },
                    required=["file_path", "start_line", "end_line"],
                ),
            ),
        ]
        return types.Tool(function_declarations=declarations)

    def dispatch(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Execute a tool call by name and return a bounded JSON-serializable dict."""
        handler = self._handlers.get(name)
        if handler is None:
            return {"error": f"Unknown tool: {name}"}
        try:
            result = handler(**args)
        except Exception as exc:  # noqa: BLE001
            return {"error": f"Tool `{name}` failed: {exc}"}

        serialized = json.dumps(result, default=str)
        if len(serialized) > _MAX_TOOL_RESPONSE_CHARS:
            return {
                "truncated": True,
                "preview": serialized[:_MAX_TOOL_RESPONSE_CHARS] + "...(truncated)",
            }
        return result

    def joern_get_call_graph(
        self,
        method_name: str,
        direction: str = "both",
        depth: int = 2,
    ) -> dict[str, Any]:
        return self._session.query_json(
            build_call_graph_query(method_name=method_name, direction=direction, depth=int(depth))
        )

    def joern_get_method_source(
        self,
        method_name: str,
        file_hint: str | None = None,
    ) -> dict[str, Any]:
        return self._session.query_json(
            build_method_source_query(method_name=method_name, file_hint=file_hint)
        )

    def joern_get_type_definition(self, type_name: str) -> dict[str, Any]:
        return self._session.query_json(build_type_definition_query(type_name=type_name))

    def joern_trace_dataflow(
        self,
        source_pattern: str,
        sink_pattern: str,
        max_flows: int = 5,
    ) -> dict[str, Any]:
        return self._session.query_json(
            build_trace_dataflow_query(
                source_pattern=source_pattern,
                sink_pattern=sink_pattern,
                max_flows=int(max_flows),
            )
        )

    def joern_get_symbol_references(
        self,
        symbol_name: str,
        max_results: int = 20,
    ) -> dict[str, Any]:
        return self._session.query_json(
            build_symbol_references_query(symbol_name=symbol_name, max_results=int(max_results))
        )

    def joern_get_control_structures(self, method_name: str) -> dict[str, Any]:
        return self._session.query_json(build_control_structures_query(method_name=method_name))

    def repo_read_lines(
        self,
        file_path: str,
        start_line: int,
        end_line: int,
    ) -> dict[str, Any]:
        target = (self._repo_path / file_path.lstrip("/")).resolve()
        try:
            target.relative_to(self._repo_path)
        except ValueError:
            return {"error": f"Path escapes repository root: {file_path}"}
        if not target.is_file():
            return {"error": f"File not found: {file_path}"}

        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, int(start_line))
        end = min(len(lines), max(start, int(end_line)), start + 149)
        numbered = "\n".join(f"{idx:>4}: {lines[idx - 1]}" for idx in range(start, end + 1))
        return {
            "file_path": target.relative_to(self._repo_path).as_posix(),
            "start_line": start,
            "end_line": end,
            "total_lines": len(lines),
            "content": numbered,
        }
