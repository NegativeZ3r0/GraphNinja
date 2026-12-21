// Standalone Joern CPGQL script for PR-scoped inter-procedural taint slicing.
// Usage (CLI fallback):
//   joern --script joern_scripts/taint_slice.sc \
//     --param cpgFile=/path/to/cpg.bin \
//     --param changedFilesCsv="src/parser.cpp,src/main.cpp" \
//     --param outFile=/path/to/taint_slices.json

import io.joern.dataflowengineoss.language._
import io.joern.dataflowengineoss.queryengine.EngineContext
import ujson._

@main def exec(
  cpgFile: String,
  changedFilesCsv: String = "",
  outFile: String = "taint_slices.json",
  maxFlows: Int = 50
): Unit = {
  importCpg(cpgFile)

  val sourceRegex =
    "^(getenv|recv|recvfrom|recvmsg|read|pread|fread|fgets|gets|scanf|fscanf|sscanf|vscanf|vfscanf|vsscanf|getchar|getline|getdelim|accept|SSL_read|BIO_read|cin|operator>>)$"
  val sinkRegex =
    "^(strcpy|strncpy|strcat|strncat|sprintf|vsprintf|snprintf|vsnprintf|memcpy|memmove|memset|bcopy|system|popen|execl|execle|execlp|execv|execve|execvp|ShellExecuteA|ShellExecuteW|printf|fprintf|dprintf|syslog|malloc|calloc|realloc|free|fopen|open|openat|dlopen|LoadLibraryA|LoadLibraryW|mysql_query|sqlite3_exec|PQexec)$"

  val changedFiles: Set[String] =
    changedFilesCsv.split(",").map(_.trim).filter(_.nonEmpty).toSet

  val callSources = cpg.call.name(sourceRegex).argument
  val argvSources = cpg.parameter.name("^(argv|envp|buf|input|payload|req|request|packet|data)$")
  val allSources  = callSources ++ argvSources

  val candidateSinks =
    if (changedFiles.isEmpty) {
      cpg.call.name(sinkRegex).argument
    } else {
      cpg.call
        .name(sinkRegex)
        .filter { call =>
          val fname = call.file.name.headOption.getOrElse("")
          changedFiles.exists(cf => fname.endsWith(cf) || cf.endsWith(fname))
        }
        .argument
    }

  val flows = candidateSinks.reachableByFlows(allSources).l.take(maxFlows)

  val jsonFlows = flows.zipWithIndex.map { case (flow, idx) =>
    val elements = flow.elements.map { elem =>
      val methodOpt = elem match {
        case cfg: io.shiftleft.codepropertygraph.generated.nodes.CfgNode =>
          Option(cfg.method).map(_.fullName).getOrElse("<unknown>")
        case _ => "<unknown>"
      }
      val fileOpt = elem match {
        case cfg: io.shiftleft.codepropertygraph.generated.nodes.CfgNode =>
          cfg.file.name.headOption.getOrElse("<unknown>")
        case _ => "<unknown>"
      }
      ujson.Obj(
        "file"   -> fileOpt,
        "line"   -> elem.lineNumber.getOrElse(-1),
        "method" -> methodOpt,
        "code"   -> elem.code,
        "label"  -> elem.label
      )
    }

    val first = flow.elements.headOption
    val last  = flow.elements.lastOption
    ujson.Obj(
      "slice_id"    -> s"slice-${idx + 1}",
      "source_code" -> first.map(_.code).getOrElse(""),
      "sink_code"   -> last.map(_.code).getOrElse(""),
      "steps"       -> ujson.Arr.from(elements)
    )
  }

  val payload = ujson.Obj("slices" -> ujson.Arr.from(jsonFlows))
  os.write.over(os.Path(outFile, os.pwd), ujson.write(payload, indent = 2))
}
