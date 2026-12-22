/**
 * @name OS command injection through Process.Start
 * @description Request data reaches a process command line: the Arguments/FileName of a
 *              ProcessStartInfo, Process.Start(fileName, arguments), or any argument of a
 *              shell (cmd.exe /c, sh -c, bash -c, powershell -Command). Pass untrusted values
 *              as separate ArgumentList entries to a non-shell executable instead.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision high
 * @id demobank/cs/process-command-injection
 * @tags security
 *       external/cwe/cwe-078
 *       external/cwe/cwe-088
 */

/*
 * CWE-78: OS command injection.
 *
 * BAD:   new ProcessStartInfo("cmd.exe", "/c wkhtmltopdf --title \"" + title + "\" in.html out.pdf");
 * GOOD:  var psi = new ProcessStartInfo("wkhtmltopdf");
 *        psi.ArgumentList.Add("--title"); psi.ArgumentList.Add(title);   // no shell, one argv entry
 */

import csharp
import DemoBank.Banking

/** Holds if `e` is a string constant naming a command interpreter. */
predicate isShellName(Expr e) {
  e.getValue().regexpMatch("(?i).*(cmd(\\.exe)?|/bin/(ba|z|da)?sh|(ba|z)?sh|powershell(\\.exe)?|pwsh(\\.exe)?)")
}

class CommandLineSink extends Expr {
  CommandLineSink() {
    // new ProcessStartInfo(fileName, arguments)
    exists(ObjectCreation oc |
      oc.getType().hasFullyQualifiedName("System.Diagnostics", "ProcessStartInfo") and
      this = oc.getAnArgument() and
      this.getType() instanceof StringType
    )
    or
    // Process.Start(fileName, arguments)
    exists(MethodCall mc |
      mc.getTarget().hasFullyQualifiedName("System.Diagnostics", "Process", "Start") and
      this = mc.getAnArgument() and
      this.getType() instanceof StringType
    )
    or
    // psi.Arguments = ... / psi.FileName = ...
    exists(AssignableDefinition def, Property p |
      p = def.getTarget() and
      p.getDeclaringType().hasFullyQualifiedName("System.Diagnostics", "ProcessStartInfo") and
      p.getName() = ["Arguments", "FileName"] and
      this = def.getSource()
    )
    or
    // ArgumentList entries of a shell: { "-c", command }
    exists(ObjectCreation oc, Expr shell |
      oc.getType().hasFullyQualifiedName("System.Diagnostics", "ProcessStartInfo") and
      shell = oc.getArgument(0) and
      isShellName(shell) and
      this = oc.getInitializer().getAChild*() and
      this.getType() instanceof StringType and
      not this = shell
    )
  }
}

module CommandConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n instanceof UserInput }

  predicate isSink(DataFlow::Node n) { n.asExpr() instanceof CommandLineSink }

  predicate isBarrier(DataFlow::Node n) { isSafeScalarType(n.getType()) }

  predicate isAdditionalFlowStep(DataFlow::Node pred, DataFlow::Node succ) { dtoPropertyStep(pred, succ) }
}

module CommandFlow = TaintTracking::Global<CommandConfig>;

import CommandFlow::PathGraph

from CommandFlow::PathNode source, CommandFlow::PathNode sink
where CommandFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Process command line built from $@.", source.getNode(), "user input"
