"""Safe CPGQL query builders and C/C++ source/sink catalogs for Joern."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

JSON_START_MARKER: Final[str] = "<<<GRAPHNINJA_JSON_START>>>"
JSON_END_MARKER: Final[str] = "<<<GRAPHNINJA_JSON_END>>>"
FILE_START_MARKER: Final[str] = "<<<GRAPHNINJA_FILE_START>>>"
FILE_END_MARKER: Final[str] = "<<<GRAPHNINJA_FILE_END>>>"


@dataclass(frozen=True, slots=True)
class SinkRule:
    """Metadata mapping a dangerous C/C++ sink API to its vulnerability class."""

    name: str
    category: str
    cwe_hint: str
    base_risk: float


WELL_KNOWN_CPP_SOURCES: Final[tuple[str, ...]] = (
    # Environment / CLI
    "getenv",
    "secure_getenv",
    # Network / Socket / TLS
    "recv",
    "recvfrom",
    "recvmsg",
    "accept",
    "SSL_read",
    "BIO_read",
    # File / Stream / Standard Input
    "read",
    "pread",
    "fread",
    "fgets",
    "gets",
    "scanf",
    "fscanf",
    "sscanf",
    "vscanf",
    "vfscanf",
    "vsscanf",
    "getchar",
    "getline",
    "getdelim",
    "cin",
    "operator>>",
)

WELL_KNOWN_SOURCE_PARAM_NAMES: Final[tuple[str, ...]] = (
    "argv",
    "envp",
    "buf",
    "buffer",
    "input",
    "payload",
    "packet",
    "req",
    "request",
    "user_input",
    "data",
    "raw",
    "len",
    "size",
    "count",
    "msg",
    "str",
    "cmd",
    "path",
    "url",
    "host",
    "key",
    "body",
    "frame",
    "chunk",
)

WELL_KNOWN_CPP_SINKS: Final[tuple[SinkRule, ...]] = (
    # Memory / Buffer Overflow (CWE-120 / CWE-787)
    SinkRule("strcpy", "Buffer Overflow", "CWE-120", 0.95),
    SinkRule("strncpy", "Buffer Overflow", "CWE-120", 0.72),
    SinkRule("strcat", "Buffer Overflow", "CWE-120", 0.92),
    SinkRule("strncat", "Buffer Overflow", "CWE-120", 0.70),
    SinkRule("sprintf", "Buffer Overflow", "CWE-120", 0.94),
    SinkRule("vsprintf", "Buffer Overflow", "CWE-120", 0.94),
    SinkRule("snprintf", "Buffer Overflow", "CWE-120", 0.60),
    SinkRule("vsnprintf", "Buffer Overflow", "CWE-120", 0.60),
    SinkRule("memcpy", "Out-of-Bounds Write", "CWE-787", 0.85),
    SinkRule("memmove", "Out-of-Bounds Write", "CWE-787", 0.80),
    SinkRule("memset", "Out-of-Bounds Write", "CWE-787", 0.65),
    SinkRule("bcopy", "Out-of-Bounds Write", "CWE-787", 0.85),
    # OS Command Injection (CWE-78)
    SinkRule("system", "OS Command Injection", "CWE-78", 0.98),
    SinkRule("popen", "OS Command Injection", "CWE-78", 0.96),
    SinkRule("execl", "OS Command Injection", "CWE-78", 0.92),
    SinkRule("execle", "OS Command Injection", "CWE-78", 0.92),
    SinkRule("execlp", "OS Command Injection", "CWE-78", 0.92),
    SinkRule("execv", "OS Command Injection", "CWE-78", 0.92),
    SinkRule("execve", "OS Command Injection", "CWE-78", 0.92),
    SinkRule("execvp", "OS Command Injection", "CWE-78", 0.92),
    SinkRule("ShellExecuteA", "OS Command Injection", "CWE-78", 0.95),
    SinkRule("ShellExecuteW", "OS Command Injection", "CWE-78", 0.95),
    # Format String (CWE-134)
    SinkRule("printf", "Format String Vulnerability", "CWE-134", 0.82),
    SinkRule("fprintf", "Format String Vulnerability", "CWE-134", 0.82),
    SinkRule("dprintf", "Format String Vulnerability", "CWE-134", 0.82),
    SinkRule("syslog", "Format String Vulnerability", "CWE-134", 0.86),
    # Memory Lifecycle / Integer Overflow in Allocation (CWE-190 / CWE-416)
    SinkRule("malloc", "Integer Overflow / Allocation", "CWE-190", 0.68),
    SinkRule("calloc", "Integer Overflow / Allocation", "CWE-190", 0.65),
    SinkRule("realloc", "Memory Management / UAF", "CWE-416", 0.74),
    SinkRule("free", "Use-After-Free / Double Free", "CWE-416", 0.78),
    SinkRule("<operator>.delete", "Use-After-Free / Double Free", "CWE-416", 0.86),
    SinkRule("delete", "Use-After-Free / Double Free", "CWE-416", 0.86),
    # Path Traversal / Dynamic Loading (CWE-22 / CWE-426)
    SinkRule("fopen", "Path Traversal", "CWE-22", 0.75),
    SinkRule("open", "Path Traversal", "CWE-22", 0.75),
    SinkRule("openat", "Path Traversal", "CWE-22", 0.75),
    SinkRule("dlopen", "Untrusted Library Load", "CWE-426", 0.88),
    SinkRule("LoadLibraryA", "Untrusted Library Load", "CWE-426", 0.88),
    SinkRule("LoadLibraryW", "Untrusted Library Load", "CWE-426", 0.88),
    # SQL Injection (CWE-89)
    SinkRule("mysql_query", "SQL Injection", "CWE-89", 0.92),
    SinkRule("sqlite3_exec", "SQL Injection", "CWE-89", 0.92),
    SinkRule("PQexec", "SQL Injection", "CWE-89", 0.92),
)

SINK_LOOKUP: Final[dict[str, SinkRule]] = {
    rule.name: rule for rule in WELL_KNOWN_CPP_SINKS
}


def escape_scala_string(value: str) -> str:
    """Safely escape a Python string for embedding inside a Scala double-quoted literal."""
    cleaned = value.replace("\x00", "")
    return (
        cleaned.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _wrap_json_print(scala_body: str) -> str:
    compact_lines = [line for line in scala_body.splitlines() if line.strip()]
    indented = "\n".join(f"  {line}" for line in compact_lines)
    return (
        "(() => {\n"
        f"{indented}\n"
        "  val __json = ujson.write(__result)\n"
        '  val __tmp = java.nio.file.Files.createTempFile("graphninja_", ".json")\n'
        "  java.nio.file.Files.writeString(__tmp, __json, java.nio.charset.StandardCharsets.UTF_8)\n"
        f'  "{FILE_START_MARKER}" + __tmp.toAbsolutePath.toString + "{FILE_END_MARKER}"\n'
        "})()"
    )


def build_import_cpg_query(cpg_path: str) -> str:
    """Load an existing cpg.bin into the running Joern server session."""
    escaped = escape_scala_string(cpg_path)
    return f'importCpg("{escaped}")'


def build_pr_taint_slice_query(
    changed_files: list[str],
    max_flows: int = 50,
    sources: tuple[str, ...] = WELL_KNOWN_CPP_SOURCES,
    source_params: tuple[str, ...] = WELL_KNOWN_SOURCE_PARAM_NAMES,
    sinks: tuple[SinkRule, ...] = WELL_KNOWN_CPP_SINKS,
) -> str:
    """Build CPGQL query for Stage 2 inter-procedural taint slicing anchored to PR files."""
    source_regex = escape_scala_string(
        "^(?:.*::)?(" + "|".join(re.escape(s) for s in sources) + ")$"
    )
    param_regex = escape_scala_string(
        "(?i).*(" + "|".join(re.escape(p) for p in source_params) + ").*"
    )
    sink_regex = escape_scala_string(
        "^(?:.*::)?(" + "|".join(re.escape(rule.name) for rule in sinks) + ")$"
    )
    files_scala = ", ".join(f'"{escape_scala_string(f)}"' for f in changed_files)

    body = f"""
import io.joern.dataflowengineoss.language._

val changedFiles: Set[String] = Set({files_scala})
def matchesChangedFile(fname: String): Boolean = {{
  val norm = fname.replace('\\\\', '/')
  norm.nonEmpty && changedFiles.exists(cf => norm.endsWith(cf) || cf.endsWith(norm))
}}
val callSources = cpg.call.name("{source_regex}").argument.l
val paramSources = cpg.parameter.name("{param_regex}").l
val prMethodParams =
  if (changedFiles.isEmpty) List.empty
  else cpg.method.filter(m => matchesChangedFile(m.filename)).parameter.l
val allSources = (callSources ++ paramSources ++ prMethodParams).distinct

val targetSinkCalls =
  if (changedFiles.isEmpty) {{
    cpg.call.name("{sink_regex}").l
  }} else {{
    cpg.call.name("{sink_regex}").filter {{ c =>
      val fname = c.file.name.headOption.filter(_.nonEmpty).getOrElse(Option(c.method).map(_.filename).getOrElse(""))
      matchesChangedFile(fname)
    }}.l
  }}

val sinkArgs = targetSinkCalls.flatMap(_.argument.l)
val flows = sinkArgs.iterator.reachableByFlows(allSources.iterator).l.take({max_flows})

val jsonFlows = flows.zipWithIndex.map {{ case (flow, idx) =>
  val elems = flow.elements.map {{ e =>
    val (fileOpt, methodOpt) = e match {{
      case cfg: io.shiftleft.codepropertygraph.generated.nodes.CfgNode =>
        (cfg.file.name.headOption.getOrElse("<unknown>"), Option(cfg.method).map(_.fullName).getOrElse("<unknown>"))
      case _ => ("<unknown>", "<unknown>")
    }}
    ujson.Obj(
      "file" -> fileOpt,
      "line" -> e.lineNumber.getOrElse(-1),
      "method" -> methodOpt,
      "code" -> e.code,
      "label" -> e.label
    )
  }}
  val lastNode = flow.elements.lastOption
  val sinkName = lastNode match {{
    case Some(cfg: io.shiftleft.codepropertygraph.generated.nodes.CfgNode) =>
      cfg.astParent match {{
        case call: io.shiftleft.codepropertygraph.generated.nodes.Call => call.name
        case _ => ""
      }}
    case _ => ""
  }}
  ujson.Obj(
    "slice_id" -> s"slice-${{idx + 1}}",
    "source_code" -> flow.elements.headOption.map(_.code).getOrElse(""),
    "sink_name" -> sinkName,
    "steps" -> ujson.Arr.from(elems)
  )
}}

val directSinks = targetSinkCalls.take({max_flows}).map {{ c =>
  ujson.Obj(
    "sink_name" -> c.name,
    "file" -> c.file.name.headOption.getOrElse("<unknown>"),
    "line" -> c.lineNumber.getOrElse(-1),
    "method" -> Option(c.method).map(_.fullName).getOrElse("<unknown>"),
    "code" -> c.code
  )
}}

val __result = ujson.Obj(
  "slices" -> ujson.Arr.from(jsonFlows),
  "direct_sinks" -> ujson.Arr.from(directSinks)
)
"""
    return _wrap_json_print(body)


def build_call_graph_query(
    method_name: str, direction: str = "both", depth: int = 2
) -> str:
    """Query callers and/or callees of a C/C++ method in the full codebase CPG."""
    safe_name = escape_scala_string(method_name)
    clamped_depth = max(1, min(depth, 4))
    safe_dir = direction if direction in {"callers", "callees", "both"} else "both"

    body = f"""
val targetMethods = cpg.method.name("{safe_name}").l
val callers = if ("{safe_dir}" == "callers" || "{safe_dir}" == "both") {{
  targetMethods.flatMap(_.caller.repeat(_.caller)(_.maxDepth({clamped_depth})).dedup.l).take(30).map {{ m =>
    ujson.Obj(
      "name" -> m.name,
      "full_name" -> m.fullName,
      "file" -> m.filename,
      "line" -> m.lineNumber.getOrElse(-1)
    )
  }}
}} else List.empty

val callees = if ("{safe_dir}" == "callees" || "{safe_dir}" == "both") {{
  targetMethods.flatMap(_.callee.repeat(_.callee)(_.maxDepth({clamped_depth})).dedup.l).take(30).map {{ m =>
    ujson.Obj(
      "name" -> m.name,
      "full_name" -> m.fullName,
      "file" -> m.filename,
      "line" -> m.lineNumber.getOrElse(-1)
    )
  }}
}} else List.empty

val __result = ujson.Obj(
  "method" -> "{safe_name}",
  "matches" -> targetMethods.size,
  "callers" -> ujson.Arr.from(callers),
  "callees" -> ujson.Arr.from(callees)
)
"""
    return _wrap_json_print(body)


def build_method_source_query(method_name: str, file_hint: str | None = None) -> str:
    """Retrieve method signature, parameters, file/line span, and code snippet."""
    safe_name = escape_scala_string(method_name)
    safe_hint = escape_scala_string(file_hint or "")

    body = f"""
def safeRegex(raw: String): String = try {{
  java.util.regex.Pattern.compile(raw)
  raw
}} catch {{
  case _: java.util.regex.PatternSyntaxException => java.util.regex.Pattern.quote(raw)
}}
val namePattern = safeRegex("{safe_name}")
val hint = "{safe_hint}"
val methods = cpg.method.name(namePattern).filter {{ m =>
  hint.isEmpty || m.filename.endsWith(hint) || m.filename.contains(hint)
}}.take(5).l

val items = methods.map {{ m =>
  ujson.Obj(
    "name" -> m.name,
    "full_name" -> m.fullName,
    "signature" -> m.signature,
    "file" -> m.filename,
    "line_start" -> m.lineNumber.getOrElse(-1),
    "line_end" -> m.lineNumberEnd.getOrElse(-1),
    "parameters" -> ujson.Arr.from(m.parameter.l.map(p => ujson.Obj("name" -> p.name, "type" -> p.typeFullName))),
    "code" -> m.code.take(4000)
  )
}}

val __result = ujson.Obj("methods" -> ujson.Arr.from(items))
"""
    return _wrap_json_print(body)


def build_type_definition_query(type_name: str) -> str:
    """Retrieve struct/class/union members and inheritance for buffer/type safety verification."""
    safe_type = escape_scala_string(type_name)

    body = f"""
val types = cpg.typeDecl.name("{safe_type}").take(5).l
val items = types.map {{ t =>
  ujson.Obj(
    "name" -> t.name,
    "full_name" -> t.fullName,
    "file" -> t.filename,
    "line" -> t.lineNumber.getOrElse(-1),
    "inherits_from" -> ujson.Arr.from(t.inheritsFromTypeFullName.map(ujson.Str(_))),
    "members" -> ujson.Arr.from(t.member.l.map(m => ujson.Obj(
      "name" -> m.name,
      "type" -> m.typeFullName,
      "code" -> m.code
    )))
  )
}}

val __result = ujson.Obj("types" -> ujson.Arr.from(items))
"""
    return _wrap_json_print(body)


def build_trace_dataflow_query(
    source_pattern: str,
    sink_pattern: str,
    max_flows: int = 5,
) -> str:
    """Run an on-demand inter-procedural reachableByFlows query for the Gemini agent."""
    safe_src = escape_scala_string(source_pattern)
    safe_sink = escape_scala_string(sink_pattern)
    clamped_max = max(1, min(max_flows, 15))

    body = f"""
import io.joern.dataflowengineoss.language._

val src = cpg.call.name("{safe_src}").argument.l ++ cpg.parameter.name("{safe_src}").l ++ cpg.identifier.name("{safe_src}").l
val snk = cpg.call.name("{safe_sink}").argument.l ++ cpg.identifier.name("{safe_sink}").l
val flows = snk.iterator.reachableByFlows(src.iterator).l.take({clamped_max})

val items = flows.map {{ f =>
  ujson.Arr.from(f.elements.map {{ e =>
    val (fileOpt, methodOpt) = e match {{
      case cfg: io.shiftleft.codepropertygraph.generated.nodes.CfgNode =>
        (cfg.file.name.headOption.getOrElse("<unknown>"), Option(cfg.method).map(_.fullName).getOrElse("<unknown>"))
      case _ => ("<unknown>", "<unknown>")
    }}
    ujson.Obj(
      "file" -> fileOpt,
      "line" -> e.lineNumber.getOrElse(-1),
      "method" -> methodOpt,
      "code" -> e.code
    )
  }})
}}

val __result = ujson.Obj(
  "source_pattern" -> "{safe_src}",
  "sink_pattern" -> "{safe_sink}",
  "flow_count" -> items.size,
  "flows" -> ujson.Arr.from(items)
)
"""
    return _wrap_json_print(body)


def build_symbol_references_query(symbol_name: str, max_results: int = 20) -> str:
    """Find call sites and identifier references to a function or variable across the codebase."""
    safe_sym = escape_scala_string(symbol_name)
    clamped_max = max(1, min(max_results, 50))

    body = f"""
val calls = cpg.call.name("{safe_sym}").take({clamped_max}).l.map {{ c =>
  ujson.Obj(
    "kind" -> "call",
    "file" -> c.file.name.headOption.getOrElse("<unknown>"),
    "line" -> c.lineNumber.getOrElse(-1),
    "method" -> Option(c.method).map(_.fullName).getOrElse("<unknown>"),
    "code" -> c.code
  )
}}

val idents = cpg.identifier.name("{safe_sym}").take({clamped_max}).l.map {{ i =>
  ujson.Obj(
    "kind" -> "identifier",
    "file" -> i.file.name.headOption.getOrElse("<unknown>"),
    "line" -> i.lineNumber.getOrElse(-1),
    "method" -> Option(i.method).map(_.fullName).getOrElse("<unknown>"),
    "code" -> i.code
  )
}}

val __result = ujson.Obj(
  "symbol" -> "{safe_sym}",
  "references" -> ujson.Arr.from((calls ++ idents).take({clamped_max}))
)
"""
    return _wrap_json_print(body)


def build_control_structures_query(method_name: str) -> str:
    """Inspect branch/loop conditions inside a method to verify bounds checks or sanitizers."""
    safe_name = escape_scala_string(method_name)

    body = f"""
val guards = cpg.method.name("{safe_name}").controlStructure.take(40).l.map {{ cs =>
  ujson.Obj(
    "type" -> cs.controlStructureType,
    "file" -> cs.file.name.headOption.getOrElse("<unknown>"),
    "line" -> cs.lineNumber.getOrElse(-1),
    "condition" -> cs.condition.code.headOption.getOrElse(""),
    "code" -> cs.code.take(300)
  )
}}

val __result = ujson.Obj(
  "method" -> "{safe_name}",
  "control_structures" -> ujson.Arr.from(guards)
)
"""
    return _wrap_json_print(body)


def build_inspect_symbol_query(name: str, file_hint: str | None = None) -> str:
    """Unified CPG query returning function (source, callers, callees, guards) and/or type layout."""
    safe_name = escape_scala_string(name)
    safe_hint = escape_scala_string(file_hint or "")

    body = f"""
def safeRegex(raw: String): String = try {{
  java.util.regex.Pattern.compile(raw)
  raw
}} catch {{
  case _: java.util.regex.PatternSyntaxException => java.util.regex.Pattern.quote(raw)
}}
val namePattern = safeRegex("{safe_name}")
val hint = "{safe_hint}"
val methods = cpg.method.name(namePattern).filter {{ m =>
  hint.isEmpty || m.filename.endsWith(hint) || m.filename.contains(hint)
}}.take(3).l
val methodItems = methods.map {{ m =>
  val callers = m.caller.dedup.take(10).l.map(c => s"${{c.name}} (${{c.filename}}:${{c.lineNumber.getOrElse(-1)}})")
  val callees = m.callee.dedup.take(10).l.map(c => c.name)
  val guards = m.controlStructure.take(15).l.map(cs => s"L${{cs.lineNumber.getOrElse(-1)}} ${{cs.controlStructureType}}: ${{cs.condition.code.headOption.getOrElse("")}}")
  ujson.Obj(
    "name" -> m.name,
    "signature" -> m.signature,
    "file" -> m.filename,
    "lines" -> s"${{m.lineNumber.getOrElse(-1)}}-${{m.lineNumberEnd.getOrElse(-1)}}",
    "callers" -> ujson.Arr.from(callers.map(ujson.Str(_))),
    "callees" -> ujson.Arr.from(callees.map(ujson.Str(_))),
    "guards" -> ujson.Arr.from(guards.map(ujson.Str(_))),
    "code" -> m.code.take(2500)
  )
}}
val types = cpg.typeDecl.name(namePattern).take(3).l
val typeItems = types.map {{ t =>
  ujson.Obj(
    "name" -> t.name,
    "file" -> t.filename,
    "line" -> t.lineNumber.getOrElse(-1),
    "inherits" -> ujson.Arr.from(t.inheritsFromTypeFullName.map(ujson.Str(_))),
    "members" -> ujson.Arr.from(t.member.take(25).l.map(m => ujson.Str(s"${{m.typeFullName}} ${{m.name}} (${{m.code}})")))
  )
}}
val __result = ujson.Obj(
  "symbol" -> "{safe_name}",
  "functions" -> ujson.Arr.from(methodItems),
  "types" -> ujson.Arr.from(typeItems)
)
"""
    return _wrap_json_print(body)


def build_find_references_query(
    symbol: str,
    trace_to_sink: str | None = None,
    max_results: int = 15,
) -> str:
    """Unified CPG query returning symbol call/identifier sites plus optional inter-procedural flows."""
    safe_sym = escape_scala_string(symbol)
    safe_sink = escape_scala_string(trace_to_sink or "")
    clamped_max = max(1, min(max_results, 30))

    body = f"""
import io.joern.dataflowengineoss.language._
def safeRegex(raw: String): String = try {{
  java.util.regex.Pattern.compile(raw)
  raw
}} catch {{
  case _: java.util.regex.PatternSyntaxException => java.util.regex.Pattern.quote(raw)
}}
val symPattern = safeRegex("{safe_sym}")
val calls = cpg.call.name(symPattern).take({clamped_max}).l.map {{ c =>
  ujson.Obj(
    "kind" -> "call",
    "loc" -> s"${{c.file.name.headOption.getOrElse("<unknown>")}}:${{c.lineNumber.getOrElse(-1)}}",
    "in" -> Option(c.method).map(_.fullName).getOrElse("<unknown>"),
    "code" -> c.code.take(160)
  )
}}
val idents = cpg.identifier.name(symPattern).take({clamped_max}).l.map {{ i =>
  ujson.Obj(
    "kind" -> "ref",
    "loc" -> s"${{i.file.name.headOption.getOrElse("<unknown>")}}:${{i.lineNumber.getOrElse(-1)}}",
    "in" -> Option(i.method).map(_.fullName).getOrElse("<unknown>"),
    "code" -> i.code.take(160)
  )
}}
val sinkPattern = if ("{safe_sink}".nonEmpty) safeRegex("{safe_sink}") else ""
val flowItems = if (sinkPattern.nonEmpty) {{
  val src = cpg.call.name(symPattern).argument.l ++ cpg.parameter.name(symPattern).l ++ cpg.identifier.name(symPattern).l
  val snk = cpg.call.name(sinkPattern).argument.l ++ cpg.identifier.name(sinkPattern).l
  snk.iterator.reachableByFlows(src.iterator).l.take(5).map {{ f =>
    ujson.Arr.from(f.elements.map {{ e =>
      val fileOpt = e match {{
        case cfg: io.shiftleft.codepropertygraph.generated.nodes.CfgNode => cfg.file.name.headOption.getOrElse("<unknown>")
        case _ => "<unknown>"
      }}
      ujson.Str(s"${{fileOpt}}:${{e.lineNumber.getOrElse(-1)}} ${{e.code.take(100)}}")
    }})
  }}
}} else List.empty
val __result = ujson.Obj(
  "symbol" -> "{safe_sym}",
  "references" -> ujson.Arr.from((calls ++ idents).take({clamped_max})),
  "dataflows" -> ujson.Arr.from(flowItems)
)
"""
    return _wrap_json_print(body)
