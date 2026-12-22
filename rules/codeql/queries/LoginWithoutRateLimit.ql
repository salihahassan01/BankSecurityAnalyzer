/**
 * @name Authentication endpoint without throttling or lockout
 * @description A login / token / PIN-verification action has no rate-limiting policy
 *              ([EnableRateLimiting] or a global limiter) and nothing reachable from it
 *              records failed attempts or locks the account. Passwords can be brute-forced.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision medium
 * @id demobank/cs/login-without-rate-limit
 * @tags security
 *       banking
 *       external/cwe/cwe-307
 */

/*
 * BAD:   [HttpPost("login")] public Task<IActionResult> Login(LoginRequest r) => ...
 * GOOD:  [HttpPost("login")] [EnableRateLimiting("login")] ...      // + lockout after N failures
 *        or SignInManager.PasswordSignInAsync(user, pwd, false, lockoutOnFailure: true)
 */

import csharp
import DemoBank.Banking

predicate isAuthenticationAction(ActionMethod m) {
  exists(string s | s = [m.getName(), m.getARouteText()] |
    s.regexpMatch("(?i).*(login|log-in|signin|sign-in|authenticate|token|verify-?pin|verify-?otp|otp).*")
  ) and
  not m.getUndecoratedName().regexpMatch("(?i).*(logout|signout|refresh).*")
}

predicate hasRateLimitAttribute(ActionMethod m) {
  exists(Attribute a | a = [m.getAnAttribute(), m.getController().getAnAttribute()] |
    a.getType().getName() = "EnableRateLimitingAttribute"
  )
}

predicate isDisabled(ActionMethod m) {
  m.getAnAttribute().getType().getName() = "DisableRateLimitingAttribute"
}

/** A global limiter, or RequireRateLimiting(...) applied to the whole endpoint table. */
predicate hasGlobalRateLimit() {
  exists(AssignableDefinition d | d.getTarget().(Property).getName() = "GlobalLimiter")
  or
  exists(MethodCall mc | mc.getTarget().getUndecoratedName() = "RequireRateLimiting")
}

predicate hasLockout(ActionMethod m) {
  exists(Callable c | reaches(m, c) |
    c.getUndecoratedName().regexpMatch("(?i).*(lockout|accessfailed|failedattempt|recordfailure|throttle).*")
  )
  or
  exists(MethodCall mc |
    reaches(m, mc.getEnclosingCallable()) and
    mc.getTarget().getUndecoratedName() = ["PasswordSignInAsync", "CheckPasswordSignInAsync"] and
    mc.getArgumentForName("lockoutOnFailure").getValue() = "true"
  )
}

from ActionMethod m
where
  isAuthenticationAction(m) and
  (not hasRateLimitAttribute(m) or isDisabled(m)) and
  (not hasGlobalRateLimit() or isDisabled(m)) and
  not hasLockout(m)
select m, "Authentication endpoint '" + m.getController().getName() + "." + m.getName() +
    "' has no rate limiting and no account lockout."
