/**
 * @name Insecure JWT validation parameters
 * @description TokenValidationParameters disables a critical check: token lifetime
 *              (expired tokens accepted forever), signature / signing-key validation,
 *              or the requirement that tokens are signed or carry an expiry.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision high
 * @id demobank/cs/insecure-jwt-validation
 * @tags security
 *       external/cwe/cwe-613
 *       external/cwe/cwe-347
 *       external/cwe/cwe-287
 */

/*
 * BAD:   new TokenValidationParameters { ValidateLifetime = false, ... }
 * GOOD:  new TokenValidationParameters { ValidateLifetime = true, ClockSkew = TimeSpan.FromMinutes(1), ... }
 */

import csharp

/** Gets the weakness description for disabling `prop`, and its CWE. */
string weakness(string prop, string cwe) {
  prop = "ValidateLifetime" and cwe = "CWE-613" and result = "expired tokens are accepted"
  or
  prop = "RequireExpirationTime" and cwe = "CWE-613" and result = "tokens without an expiry are accepted"
  or
  prop = "ValidateIssuerSigningKey" and cwe = "CWE-347" and result = "the signing key is not validated"
  or
  prop = "RequireSignedTokens" and cwe = "CWE-347" and result = "unsigned tokens are accepted"
  or
  prop = "ValidateIssuer" and cwe = "CWE-287" and result = "tokens from any issuer are accepted"
  or
  prop = "ValidateAudience" and cwe = "CWE-287" and result = "tokens for any audience are accepted"
}

from AssignableDefinition def, Property p, string cwe
where
  p = def.getTarget() and
  p.getDeclaringType().hasFullyQualifiedName("Microsoft.IdentityModel.Tokens", "TokenValidationParameters") and
  def.getSource().getValue() = "false" and
  exists(weakness(p.getName(), cwe))
select def.getSource(), "JWT validation weakened: " + p.getName() + " = false, so " + weakness(p.getName(), cwe) + " (" + cwe + ")."
