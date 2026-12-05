// Krineon Joern CPGQL query: interprocedural untrusted ingress to dangerous execution/format/memory sinks.
// Invocation: joern --script queries/joern/interprocedural_taint_sinks.sc --param cpgFile=cpg.bin --param outFile=leads.json

import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._
import io.joern.dataflowengineoss.queryengine.{EngineConfig, EngineContext}
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}

@main def exec(cpgFile: String, outFile: String): Unit = {
  importCpg(cpgFile)
  implicit val context: EngineContext = EngineContext(config = EngineConfig(maxCallDepth = 8))

  def esc(raw: String): String =
    Option(raw).getOrElse("")
      .replace("\\", "\\\\")
      .replace("\"", "\\\"")
      .replace("\n", "\\n")
      .replace("\r", "\\r")
      .replace("\t", "\\t")

  val ingressCalls = (
    cpg.call.nameExact("recv", "recvfrom", "read", "pread", "SSL_read", "BIO_read").argument(2).l ++
      cpg.call.nameExact("fread", "fgets", "recvmsg").argument(1).l ++
      cpg.call.nameExact("getenv").l ++
      cpg.call.nameExact("scanf", "fscanf", "sscanf").argument.l
  ).distinct

  val execAndPathSinks = cpg.call.nameExact(
    "system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve", "dlopen"
  ).argument(1)

  val formatSinks = (
    cpg.call.nameExact("printf", "vprintf").argument(1).filterNot(_.isLiteral).l ++
      cpg.call.nameExact("fprintf", "vfprintf", "syslog").argument(2).filterNot(_.isLiteral).l ++
      cpg.call.nameExact("snprintf", "vsnprintf").argument(3).filterNot(_.isLiteral).l
  )

  val sinks = (execAndPathSinks.l ++ formatSinks).distinct

  val leads = sinks.reachableByFlows(ingressCalls).l.flatMap { flow =>
    val elems = flow.elements
    (elems.headOption, elems.lastOption) match {
      case (Some(src), Some(sink)) =>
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
        val title = esc(s"Interprocedural taint from '${src.code.take(40)}' to '${sink.code.take(40)}' at $location")
        Some(
          s"""{"tool":"joern","query":"interprocedural_taint_sinks","kind":"interprocedural-taint-flow","title":"$title","location":"${esc(location)}","approachFamily":"ingress-authority","priorityScore":90,"source":"${esc(s"$srcFile:$srcLine")}","sink":"${esc(location)}","trace":$traceJson}"""
        )
      case _ => None
    }
  }.distinct

  val payload = leads.mkString("[\n  ", ",\n  ", "\n]\n")
  Files.write(Paths.get(outFile), payload.getBytes(StandardCharsets.UTF_8))
}
