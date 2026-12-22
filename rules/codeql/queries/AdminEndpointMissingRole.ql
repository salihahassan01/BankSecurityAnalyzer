/**
 * @name Privileged endpoint without role or policy requirement
 * @description An action whose controller, route or name marks it as administrative
 *              (admin, back-office, operations, internal, staff) only requires an
 *              authenticated user. Any customer can call it.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.8
 * @precision medium
 * @id demobank/cs/admin-endpoint-missing-role
 * @tags security
 *       banking
 *       external/cwe/cwe-862
 *       external/cwe/cwe-285
 */

/*
 * BAD:   [Route("api/admin")] [Authorize] public class AdminController ...  // any logged-in user
 * GOOD:  [Route("api/admin")] [Authorize(Roles = "Admin")]  (or [Authorize(Policy = "BackOffice")])
 */

import csharp
import DemoBank.Banking

/** Holds if `a` is an [Authorize] attribute that names roles or a policy. */
predicate isRoleOrPolicyAuthorize(Attribute a) {
  a.getType().getName() = "AuthorizeAttribute" and
  (
    exists(a.getArgument(0)) // [Authorize("PolicyName")]
    or
    exists(AssignExpr named | named = a.getAChild() |
      named.getLeftOperand().(PropertyAccess).getTarget().getUndecoratedName() = ["Roles", "Policy"]
    )
    or
    exists(PropertyAccess pa | pa = a.getAChild*() | pa.getTarget().getUndecoratedName() = ["Roles", "Policy"])
  )
  or
  // Custom attributes that encode a role/permission requirement
  a.getType().getName().regexpMatch("(?i).*(role|permission|policy|admin).*Attribute") and
  not a.getType().getName() = "AllowAnonymousAttribute"
}

predicate isPrivileged(ActionMethod m) {
  exists(string s |
    s = [m.getName(), m.getController().getName(), m.getARouteText()] and
    s.regexpMatch("(?i).*(admin|backoffice|back-office|operations|internal|staff|superuser|manage).*")
  )
}

from ActionMethod m
where
  isPrivileged(m) and
  not exists(Attribute a | a = [m.getAnAttribute(), m.getController().getAnAttribute()] | isRoleOrPolicyAuthorize(a))
select m, "Privileged action '" + m.getController().getName() + "." + m.getName() +
    "' requires authentication only - no role or policy restricts it to staff."
