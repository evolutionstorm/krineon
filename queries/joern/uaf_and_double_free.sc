// Krineon Joern CPGQL query: post-free pointer use (UAF) and double-free candidates.
// Invocation: joern --script queries/joern/uaf_and_double_free.sc --param cpgFile=cpg.bin --param outFile=leads.json

import io.shiftleft.semanticcpg.language._
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}

@main def exec(cpgFile: String, outFile: String): Unit = {
  importCpg(cpgFile)

  val freeNames = Set(
    "free", "kfree", "kvfree", "vfree", "g_free", "av_free",
    "<operator>.delete", "operator delete", "operator delete[]"
  )

  def esc(raw: String): String =
    Option(raw).getOrElse("")
      .replace("\\", "\\\\")
      .replace("\"", "\\\"")
      .replace("\n", "\\n")
      .replace("\r", "\\r")

  val freeCalls = cpg.call.filter(c => freeNames.contains(c.name)).l

  val leads = freeCalls.flatMap { freeCall =>
    val argOpt = freeCall.argument.order(1).headOption
    val methodOpt = freeCall.method.headOption
    (argOpt, methodOpt) match {
      case (Some(arg), Some(method)) =>
        val freedExpr = arg.code.trim
        val freeLine = freeCall.lineNumber.getOrElse(0)
        val file = freeCall.file.name.headOption.getOrElse("unknown")
        if (freedExpr.isEmpty || freeLine <= 0) {
          Nil
        } else {
          // Check whether pointer is nulled or reassigned before subsequent uses in the same method
          val reassignments = method.call.nameExact("<operator>.assignment").filter { assign =>
            val lhs = assign.argument.order(1).code.headOption.getOrElse("").trim
            val line = assign.lineNumber.getOrElse(0)
            lhs == freedExpr && line > freeLine
          }.lineNumber.l.sorted

          val cutoffLine = reassignments.headOption.getOrElse(Int.MaxValue)

          val postFreeUses = method.ast.isCall.filter { useCall =>
            val line = useCall.lineNumber.getOrElse(0)
            line > freeLine && line < cutoffLine && useCall.id != freeCall.id && {
              val isNullAssign = useCall.name == "<operator>.assignment" &&
                useCall.argument.order(1).code.headOption.map(_.trim).contains(freedExpr)
              !isNullAssign && useCall.argument.code.l.exists(c =>
                c.trim == freedExpr || c.contains(s"$freedExpr->") || c.contains(s"*$freedExpr")
              )
            }
          }.l

          postFreeUses.map { useCall =>
            val useLine = useCall.lineNumber.getOrElse(freeLine)
            val isDoubleFree = freeNames.contains(useCall.name)
            val kind = if (isDoubleFree) "double-free" else "use-after-free"
            val score = if (isDoubleFree) 91 else 93
            val location = s"$file:$useLine"
            val title = esc(
              if (isDoubleFree) s"Double free of '$freedExpr' after free at $file:$freeLine"
              else s"Use-after-free of '$freedExpr' at $location after free at $file:$freeLine"
            )
            val traceJson =
              s"""[{"file":"${esc(file)}","line":$freeLine,"code":"${esc(freeCall.code.take(160))}"},{"file":"${esc(file)}","line":$useLine,"code":"${esc(useCall.code.take(160))}"}]"""
            s"""{"tool":"joern","query":"uaf_and_double_free","kind":"$kind","title":"$title","location":"${esc(location)}","approachFamily":"memory-lifetime","priorityScore":$score,"source":"${esc(s"$file:$freeLine")}","sink":"${esc(location)}","trace":$traceJson}"""
          }
        }
      case _ => Nil
    }
  }.distinct

  val payload = leads.mkString("[\n  ", ",\n  ", "\n]\n")
  Files.write(Paths.get(outFile), payload.getBytes(StandardCharsets.UTF_8))
}
