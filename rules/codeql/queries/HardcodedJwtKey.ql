/**
 * @name Hard-coded token signing key
 * @description A string literal flows into a SymmetricSecurityKey (directly or through a
 *              constant / fallback value). Anyone with the source code can forge tokens for
 *              any user and role.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.0
 * @precision high
 * @id demobank/cs/hardcoded-jwt-signing-key
 * @tags security
 *       external/cwe/cwe-798
 *       external/cwe/cwe-321
 */

/*
 * BAD:   const string Key = "DemoBank-Jwt-Signing-Key-2024"; ... new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Key))
 *        config["Jwt:Key"] ?? "fallback-secret"
 * GOOD:  key from a secret store / environment; fail fast at start-up when it is missing.
 */

import csharp

module KeyLiteralConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    // A string literal, or a read of a string constant (C# inlines consts, so there is no flow
    // from the declaration to its uses).
    exists(Expr e | e = n.asExpr() |
      (e instanceof StringLiteral or e instanceof MemberConstantAccess) and
      e.getType() instanceof StringType and
      e.getValue().length() >= 8
    )
  }

  predicate isSink(DataFlow::Node n) {
    exists(ObjectCreation oc |
      oc.getType().hasFullyQualifiedName("Microsoft.IdentityModel.Tokens", "SymmetricSecurityKey") and
      n.asExpr() = oc.getArgument(0)
    )
  }
}

module KeyLiteralFlow = TaintTracking::Global<KeyLiteralConfig>;

import KeyLiteralFlow::PathGraph

from KeyLiteralFlow::PathNode source, KeyLiteralFlow::PathNode sink
where KeyLiteralFlow::flowPath(source, sink)
select source.getNode(), source, sink, "Hard-coded string $@ is used as a token signing key.", source.getNode(),
  "literal"
