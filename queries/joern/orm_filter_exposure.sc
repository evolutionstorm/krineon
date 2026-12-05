// Krineon Joern CPGQL query: request-controlled fields or objects flowing into ORM filter/where sinks.
// Invocation: joern --script queries/joern/orm_filter_exposure.sc --param cpgFile=cpg.bin --param outFile=leads.json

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
      cpg.call.name("Query|Get|Param|Cookies|JSON").l
  ).distinct

  val ormSinks = cpg.call.name(
    "Filter|filter|filter_by|exclude|Where|where|OrderBy|order_by|findFirst|findMany|findUnique|findOne"
  ).argument.l.distinct

  val leads = ormSinks.reachableByFlows(sources).l.flatMap { flow =>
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
        val title = esc(s"Request-controlled data '${src.code.take(40)}' reaches ORM query sink '${sink.code.take(40)}' at $location")
        Some(
          s"""{"tool":"joern","query":"orm_filter_exposure","kind":"orm-query-filter-exposure","title":"$title","location":"${esc(location)}","approachFamily":"orm-query-filter-boundary","priorityScore":89,"source":"${esc(s"$srcFile:$srcLine")}","sink":"${esc(location)}","trace":$traceJson}"""
        )
      case _ => None
    }
  }.distinct

  val payload = leads.mkString("[\n  ", ",\n  ", "\n]\n")
  Files.write(Paths.get(outFile), payload.getBytes(StandardCharsets.UTF_8))
}
