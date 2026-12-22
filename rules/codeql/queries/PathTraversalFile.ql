/**
 * @name Path traversal in file access
 * @description A file name or path from the request is combined into a path that is opened,
 *              tested or served (File.*, FileStream, FileInfo, PhysicalFile) without being
 *              reduced with Path.GetFileName or confined to a base directory.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id demobank/cs/file-path-traversal
 * @tags security
 *       external/cwe/cwe-022
 */

/*
 * CWE-22: Path traversal.
 *
 * BAD:   var path = Path.Combine(root, userId.ToString(), fileName);  return PhysicalFile(path, ...);
 * GOOD:  var full = Path.GetFullPath(Path.Combine(root, Path.GetFileName(fileName)));
 *        if (!full.StartsWith(root + Path.DirectorySeparatorChar)) return NotFound();
 */

import csharp
import DemoBank.Banking

class FileAccessSink extends Expr {
  FileAccessSink() {
    exists(Call c, Callable t | t = c.getTarget() |
      (
        t.getDeclaringType().hasFullyQualifiedName("System.IO", ["File", "Directory", "FileStream", "FileInfo", "DirectoryInfo", "StreamReader", "StreamWriter"])
        or
        t.getDeclaringType().getABaseType*().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "ControllerBase") and
        t.getUndecoratedName() = "PhysicalFile"
        or
        t.getDeclaringType().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "PhysicalFileResult")
      ) and
      this = c.getArgument(0) and
      this.getType() instanceof StringType
    )
  }
}

module PathConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n instanceof UserInput }

  predicate isSink(DataFlow::Node n) { n.asExpr() instanceof FileAccessSink }

  predicate isBarrier(DataFlow::Node n) {
    isSafeScalarType(n.getType())
    or
    n.asExpr().(MethodCall).getTarget().hasFullyQualifiedName("System.IO", "Path", ["GetFileName", "GetFileNameWithoutExtension", "GetExtension"])
  }

  predicate isAdditionalFlowStep(DataFlow::Node pred, DataFlow::Node succ) { dtoPropertyStep(pred, succ) }
}

module PathFlow = TaintTracking::Global<PathConfig>;

import PathFlow::PathGraph

from PathFlow::PathNode source, PathFlow::PathNode sink
where PathFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "File path derived from $@ without traversal protection.", source.getNode(), "user input"
