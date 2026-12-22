/**
 * @name Exception details returned to the client
 * @description The full text of an exception (ToString(), StackTrace, InnerException) is
 *              written into an HTTP response or ProblemDetails. This discloses stack traces,
 *              SQL statements and internal type names to attackers.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 5.3
 * @precision high
 * @id demobank/cs/exception-details-exposed
 * @tags security
 *       external/cwe/cwe-209
 *       external/cwe/cwe-497
 */

/*
 * CWE-209: Generation of error message containing sensitive information.
 *
 * BAD:   catch (Exception ex) { await WriteProblem(ctx, 500, "Error", ex.ToString()); }
 * GOOD:  catch (Exception ex) { _log.LogError(ex, "..."); await WriteProblem(ctx, 500, "Error", "An unexpected error occurred."); }
 */

import csharp
import DemoBank.Banking

class ExceptionText extends Expr {
  ExceptionText() {
    exists(Expr q, Type t |
      t = q.getType() and
      t.(Class).getABaseType*().hasFullyQualifiedName("System", "Exception")
    |
      this.(MethodCall).getTarget().hasName("ToString") and q = this.(MethodCall).getQualifier()
      or
      this.(PropertyAccess).getTarget().hasName(["StackTrace", "InnerException"]) and
      q = this.(PropertyAccess).getQualifier()
    )
  }
}

class HttpResponseSink extends Expr {
  HttpResponseSink() {
    // ProblemDetails { Detail = ..., Title = ... }
    exists(AssignableDefinition def, Property p |
      p = def.getTarget() and
      p.getDeclaringType().getABaseType*().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "ProblemDetails") and
      p.getName() = ["Detail", "Title"] and
      this = def.getSource()
    )
    or
    // Response.WriteAsync(x), Response.WriteAsJsonAsync(x), Ok(x), Problem(x), StatusCode(code, x) ...
    exists(MethodCall mc, Method m | m = mc.getTarget() |
      (
        m.getUndecoratedName().regexpMatch("Write(AsJson)?Async") and
        m.getDeclaringType().getName().regexpMatch("HttpResponse.*")
        or
        m.getDeclaringType().getABaseType*().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "ControllerBase") and
        m.getUndecoratedName().regexpMatch("Ok|BadRequest|Problem|StatusCode|Content|Conflict|UnprocessableEntity|ObjectResult")
      ) and
      this = mc.getAnArgument()
    )
  }
}

module ExceptionConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof ExceptionText }

  predicate isSink(DataFlow::Node n) { n.asExpr() instanceof HttpResponseSink }
}

module ExceptionFlow = TaintTracking::Global<ExceptionConfig>;

import ExceptionFlow::PathGraph

from ExceptionFlow::PathNode source, ExceptionFlow::PathNode sink
where ExceptionFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Exception details from $@ are returned to the client.", source.getNode(),
  source.getNode().toString()
