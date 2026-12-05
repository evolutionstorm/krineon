// Krineon Joern CPGQL query: missing bounds/comparison guard before memory or command sinks.
// Invocation: joern --script queries/joern/missing_guard_to_sink.sc --param cpgFile=cpg.bin --param outFile=leads.json

import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._
import io.joern.dataflowengineoss.queryengine.{EngineConfig, EngineContext}
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}

@main def exec(cpgFile: String, outFile: String): Unit = {
  importCpg(cpgFile)
  implicit val context: EngineContext = EngineContext(config = EngineConfig(maxCallDepth = 5))

  def esc(raw: String): String =
    Option(raw).getOrElse("")
      .replace("\\", "\\\\")
      .replace("\"", "\\\"")
      .replace("\n", "\\n")
      .replace("\r", "\\r")
      .replace("\t", "\\t")

  val sources = (
    cpg.method.parameter.filterNot(_.name == "this").l ++
      cpg.call.nameExact("recv", "recvfrom", "recvmsg", "read", "pread", "fread", "fgets", "getenv").l
  ).distinct

  val lengthSinks = (
    cpg.call.nameExact("memcpy", "memmove", "bcopy", "strncpy").argument(3).l ++
      cpg.call.nameExact("strcpy", "strcat", "sprintf", "vsprintf", "gets").argument(2).l
  ).distinct

  val leads = lengthSinks.reachableByFlows(sources).l.flatMap { flow =>
    val elems = flow.elements
    (elems.headOption, elems.lastOption) match {
      case (Some(src), Some(sink)) =>
        val sinkExpr = sink.code.trim
        val hasBoundsCheck = sink.controlledBy.isCall.name(
          "<operator>.(lessThan|lessEqualsThan|greaterThan|greaterEqualsThan)"
        ).code.l.exists { cond =>
          sinkExpr.nonEmpty && cond.contains(sinkExpr.take(24))
        }
        if (hasBoundsCheck) None
        else {
          val srcFile = src.file.name.headOption.getOrElse("unknown")
          val srcLine = src.lineNumber.getOrElse(0)
          val sinkFile = sink.file.name.headOption.getOrElse(srcFile)
          val sinkLine = sink.lineNumber.getOrElse(srcLine)
          val location = s"$sinkFile:$sinkLine"
          val traceJson = elems.map { node =>
            val nf = esc(node.file.name.headOption.getOrElse("unknown"))
            val nl = node.lineNumber.getOrElse(0)
            val nc = esc(node.code.take(160))
            s"""{"file":"$nf","line":$nl,"code":"$nc"}"""
          }.mkString("[", ",", "]")
          val title = esc(s"Unguarded flow from '${src.code.take(40)}' to sink argument '${sinkExpr.take(40)}' at $location")
          Some(
            s"""{"tool":"joern","query":"missing_guard_to_sink","kind":"missing-guard-to-sink","title":"$title","location":"${esc(location)}","approachFamily":"execution-sink-backtrace","priorityScore":88,"source":"${esc(s"$srcFile:$srcLine")}","sink":"${esc(location)}","trace":$traceJson}"""
          )
        }
      case _ => None
    }
  }.distinct

  val payload = leads.mkString("[\n  ", ",\n  ", "\n]\n")
  Files.write(Paths.get(outFile), payload.getBytes(StandardCharsets.UTF_8))
}
