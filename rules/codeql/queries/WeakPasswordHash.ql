/**
 * @name Password hashed with a fast or broken hash
 * @description A password flows into MD5, SHA-1 or an unsalted single SHA-2 pass. Such hashes
 *              are cracked at billions of guesses per second; identical passwords produce
 *              identical hashes. Use PBKDF2 (Rfc2898DeriveBytes.Pbkdf2), ASP.NET Core
 *              Identity's PasswordHasher, bcrypt or Argon2.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id demobank/cs/weak-password-hash
 * @tags security
 *       external/cwe/cwe-328
 *       external/cwe/cwe-916
 */

/*
 * BAD:   Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(password)))
 * GOOD:  Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32)
 * NOT FLAGGED: MD5 of file content for an ETag (no password involved).
 */

import csharp

module PasswordToHashConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(Assignable a |
      a = n.asExpr().(AssignableRead).getTarget() and
      a.getName().regexpMatch("(?i).*(password|passwd|passphrase|pwd|^pin)") and
      not a.getName().regexpMatch("(?i).*(hash|hashed|salt).*") and
      a.getType() instanceof StringType
    )
  }

  predicate isSink(DataFlow::Node n) {
    exists(MethodCall mc, Callable t | t = mc.getTarget() |
      t.getDeclaringType().getABaseType*().hasFullyQualifiedName("System.Security.Cryptography", ["MD5", "SHA1", "SHA256", "SHA384", "SHA512", "HashAlgorithm"]) and
      t.getUndecoratedName().regexpMatch("HashData(Async)?|ComputeHash(Async)?|TryHashData") and
      n.asExpr() = mc.getAnArgument()
    )
  }
}

module PasswordHashFlow = TaintTracking::Global<PasswordToHashConfig>;

import PasswordHashFlow::PathGraph

from PasswordHashFlow::PathNode source, PasswordHashFlow::PathNode sink
where PasswordHashFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Password $@ is hashed with a fast, unsalted digest.", source.getNode(),
  source.getNode().toString()
