// Krineon Joern CPGQL query: integer truncation / wrapping arithmetic into allocation or copy sinks.
// Invocation: joern --script queries/joern/integer_truncation_to_alloc.sc --param cpgFile=cpg.bin --param outFile=leads.json

import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._
import io.joern.dataflowengineoss.queryengine.{EngineConfig, EngineContext}
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}

@main def exec(cpgFile: String, outFile: String): Unit = {
  importCpg(cpgFile)
  implicit val context: EngineContext = EngineContext(config = EngineConfig(maxCallDepth = 6))

  val narrowTypes = Set(
    "int", "short", "char", "unsigned", "unsigned int", "unsigned short",
    "uint8_t", "uint16_t", "uint32_t", "int8_t", "int16_t", "int32_t", "gint", "guint32"
  )

  val wrapArithmetic = cpg.call.nameExact(
    "<operator>.multiplication",
    "<operator>.addition",
    "<operator>.shiftLeft"
  )

  val narrowCasts = cpg.call.nameExact("<operator>.cast").filter { castCall =>
    val typ = castCall.typeFullName.toLowerCase.trim
    narrowTypes.exists(t => typ == t || typ.endsWith(s" $t"))
  }

  val sources = (wrapArithmetic.l ++ narrowCasts.l).distinct

  val allocSinks = (
    cpg.call.nameExact("malloc", "kmalloc", "kzalloc", "kvmalloc", "valloc").argument(1).l ++
      cpg.call.nameExact("realloc", "aligned_alloc").argument(2).l
  ).distinct

  val copySinks = cpg.call.nameExact(
    "memcpy", "memmove", "bcopy", "strncpy"
  ).argument(3)

  val sinks = (allocSinks.l ++ copySinks.l).distinct

  def esc(raw: String): String =
    Option(raw).getOrElse("")
      .replace("\\", "\\\\")
      .replace("\"", "\\\"")
      .replace("\n", "\\n")
      .replace("\r", "\\r")
      .replace("\t", "\\t")

  val leads = sinks.reachableByFlows(sources).l.flatMap { flow =>
    val elems = flow.elements
    val srcOpt = elems.headOption
    val sinkOpt = elems.lastOption
    (srcOpt, sinkOpt) match {
      case (Some(src), Some(sink)) =>
        val guarded = sink.controlledBy.isCall.name(
          "<operator>.(lessThan|lessEqualsThan|greaterThan|greaterEqualsThan)"
        ).code.l.exists { guardCode =>
          val srcCode = src.code.take(32)
          guardCode.contains("SIZE_MAX") || guardCode.contains("UINT32_MAX") ||
            guardCode.contains("INT_MAX") || (srcCode.nonEmpty && guardCode.contains(srcCode))
        }
        if (guarded) None
        else {
          val file = src.file.name.headOption.getOrElse("unknown")
          val line = src.lineNumber.getOrElse(0)
          val sinkFile = sink.file.name.headOption.getOrElse(file)
          val sinkLine = sink.lineNumber.getOrElse(line)
          val location = if (sinkLine > 0) s"$sinkFile:$sinkLine" else s"$file:$line"
          val traceJson = elems.map { node =>
            val nf = esc(node.file.name.headOption.getOrElse("unknown"))
            val nl = node.lineNumber.getOrElse(0)
            val nc = esc(node.code.take(160))
            s"""{"file":"$nf","line":$nl,"code":"$nc"}"""
          }.mkString("[", ",", "]")
          val title = esc(s"Unchecked arithmetic/narrowing '${src.code.take(60)}' reaches size sink at $location")
          Some(
            s"""{"tool":"joern","query":"integer_truncation_to_alloc","kind":"integer-truncation-to-alloc","title":"$title","location":"${esc(location)}","approachFamily":"representation-parser","priorityScore":89,"source":"${esc(s"$file:$line")}","sink":"${esc(location)}","trace":$traceJson}"""
          )
        }
      case _ => None
    }
  }.distinct

  val payload = leads.mkString("[\n  ", ",\n  ", "\n]\n")
  Files.write(Paths.get(outFile), payload.getBytes(StandardCharsets.UTF_8))
}
