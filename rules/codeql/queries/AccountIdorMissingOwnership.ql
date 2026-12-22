/**
 * @name Account accessed by client-supplied id without an ownership check
 * @description A controller action takes an account reference from the request (route id,
 *              query parameter or body field such as FromAccountId) and uses it to load or
 *              modify data, but nothing reachable from that action compares the account's
 *              owner with the authenticated user (ClaimTypes.NameIdentifier). Any customer can
 *              then read or move money from any other customer's account (IDOR / BOLA).
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id demobank/cs/account-idor-missing-ownership
 * @tags security
 *       banking
 *       external/cwe/cwe-639
 *       external/cwe/cwe-862
 */

/*
 * CWE-639: Authorization Bypass Through User-Controlled Key.
 *
 * BAD:
 *   [HttpPost] public Task<IActionResult> Transfer([FromBody] TransferRequest r) {
 *       var src = await _accounts.GetByIdAsync(r.FromAccountId);   // any account!
 *       src.Balance -= r.Amount; ...
 *   }
 *
 * GOOD:
 *   var src = await _accounts.GetByIdAsync(r.FromAccountId);
 *   if (src.OwnerId != User.GetUserId()) return Forbid();          // ownership check
 *   // ...or scope the query by owner:  _accounts.GetOwnedAsync(r.FromAccountId, User.GetUserId())
 */

import csharp
import DemoBank.Banking

module AccountRefToDataAccessConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n instanceof ClientAccountRef }

  predicate isSink(DataFlow::Node n) { n.asExpr() = any(DataAccessCall c).getAnArgument() }

  predicate isAdditionalFlowStep(DataFlow::Node pred, DataFlow::Node succ) { dtoPropertyStep(pred, succ) }
}

module AccountRefFlow = TaintTracking::Global<AccountRefToDataAccessConfig>;

import AccountRefFlow::PathGraph

/** Holds if some ownership check is reachable from `action` (in it, or any callee). */
predicate hasReachableOwnershipCheck(ActionMethod action) {
  exists(OwnershipCheck chk | reaches(action, chk.getEnclosingCallable()))
}

/** Holds if the data access is itself scoped by the caller's identity (e.g. WHERE OwnerId = @userId). */
predicate isScopedByIdentity(DataAccessCall dac) { isIdentityDerived(dac.getAnArgument()) }

from
  AccountRefFlow::PathNode source, AccountRefFlow::PathNode sink, ClientAccountRef ref,
  ActionMethod action, DataAccessCall dac
where
  AccountRefFlow::flowPath(source, sink) and
  ref = source.getNode() and
  action = ref.getAnEntryAction() and
  sink.getNode().asExpr() = dac.getAnArgument() and
  reaches(action, dac.getEnclosingCallable()) and
  not hasReachableOwnershipCheck(action) and
  not isScopedByIdentity(dac)
select sink.getNode(), source, sink,
  "Client-supplied account reference $@ reaches data access '" + dac.getTarget().getUndecoratedName() +
    "' in action $@ without any check that the account belongs to the authenticated user.",
  source.getNode(), source.getNode().toString(), action, action.getDeclaringType().getName() + "." + action.getName()
