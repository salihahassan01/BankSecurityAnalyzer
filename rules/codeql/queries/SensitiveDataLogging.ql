/**
 * @name Card data or credentials written to a log
 * @description A value whose name identifies payment-card data (card number / PAN, CVV),
 *              credentials (password, API key, secret) or bearer tokens flows into an
 *              ILogger call without being masked. Logs are widely readable and retained;
 *              PCI DSS forbids storing full PANs unprotected.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 6.5
 * @precision medium
 * @id demobank/cs/sensitive-data-logging
 * @tags security
 *       banking
 *       external/cwe/cwe-532
 *       external/cwe/cwe-359
 */

/*
 * CWE-532: Insertion of sensitive information into log file.
 *
 * BAD:   _logger.LogInformation("Card {CardNumber} listed", card.CardNumber);
 *        _logger.LogDebug("Issued token {Token}", response.AccessToken);
 * GOOD:  _logger.LogInformation("Card {Card} listed", CardMasking.Mask(card.CardNumber));
 */

import csharp
import DemoBank.Banking

class SensitiveRead extends Expr {
  SensitiveRead() {
    exists(Assignable a |
      a = this.(AssignableRead).getTarget() and
      isSensitiveName(a.getName()) and
      a.getType() instanceof StringType
    )
  }
}

/** A non-template argument of an ILogger / LoggerExtensions call. */
class LogArgument extends Expr {
  LogArgument() {
    exists(MethodCall mc, Method m | m = mc.getTarget() |
      (
        m.getDeclaringType().hasFullyQualifiedName("Microsoft.Extensions.Logging", ["LoggerExtensions", "ILogger"])
        or
        m.getDeclaringType().getABaseType*().hasFullyQualifiedName("Microsoft.Extensions.Logging", "ILogger")
      ) and
      m.getUndecoratedName().regexpMatch("Log(Trace|Debug|Information|Warning|Error|Critical)?") and
      this = mc.getAnArgument() and
      not this = mc.getArgumentForName("message")
    )
    or
    exists(MethodCall mc |
      mc.getTarget().getDeclaringType().hasFullyQualifiedName("System", ["Console", "Diagnostics.Debug", "Diagnostics.Trace"]) and
      this = mc.getAnArgument()
    )
  }
}

module SensitiveLogConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof SensitiveRead }

  predicate isSink(DataFlow::Node n) { n.asExpr() instanceof LogArgument }

  predicate isBarrier(DataFlow::Node n) { n.asExpr() instanceof SensitiveDataSanitizer }
}

module SensitiveLogFlow = TaintTracking::Global<SensitiveLogConfig>;

import SensitiveLogFlow::PathGraph

from SensitiveLogFlow::PathNode source, SensitiveLogFlow::PathNode sink
where SensitiveLogFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Sensitive value $@ is written to a log unmasked.", source.getNode(),
  source.getNode().toString()
