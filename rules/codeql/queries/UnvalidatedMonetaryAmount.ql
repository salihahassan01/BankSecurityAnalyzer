/**
 * @name Client-supplied amount changes a balance without a positivity check
 * @description A decimal amount bound from the request is added to or subtracted from an
 *              account balance, but the amount is never validated to be greater than zero
 *              (no [Range] attribute, no `amount <= 0` guard, no FluentValidation rule).
 *              A negative amount reverses the direction of a transfer.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id demobank/cs/unvalidated-monetary-amount
 * @tags security
 *       banking
 *       external/cwe/cwe-020
 *       external/cwe/cwe-1284
 */

/*
 * CWE-20 / CWE-1284: Improper validation of a specified quantity.
 *
 * BAD:
 *   public record TransferRequest(int From, string To, decimal Amount);
 *   if (src.Balance < r.Amount) throw ...;      // -500 passes this check
 *   src.Balance -= r.Amount;                     // ...and credits the sender
 *
 * GOOD:
 *   public record TransferRequest(int From, string To, [Range(typeof(decimal), "0.01", "1000000")] decimal Amount);
 *   // or: if (r.Amount <= 0) return BadRequest();
 */

import csharp
import DemoBank.Banking

/** Holds if `m` carries a declarative range/positivity validation attribute. */
predicate hasValidationAttribute(MonetaryAmountMember m) {
  m.(Attributable).getAnAttribute().getType().getName().regexpMatch("(Range|Positive|GreaterThan|MinValue|Min)Attribute")
}

/** Holds if `e` is a numeric constant no greater than 0.01 (i.e. a positivity bound). */
predicate isPositivityBound(Expr e) {
  exists(string v | v = e.getValue() | v.toFloat() <= 0.01 and v.toFloat() >= 0)
  or
  e.(FieldAccess).getTarget().hasFullyQualifiedName("System.Decimal", "Zero")
  or
  e.(PropertyAccess).getTarget().getUndecoratedName() = "Zero"
}

/** An access to the same member as `m` (any qualifier). */
Expr anAccessTo(MonetaryAmountMember m) {
  result.(PropertyAccess).getTarget() = m or
  result.(ParameterAccess).getTarget() = m
}

/** Holds if somewhere in the code base `m` is compared with zero, or validated fluently. */
predicate hasImperativeValidation(MonetaryAmountMember m) {
  exists(ComparisonOperation cmp |
    cmp.getAnOperand() = anAccessTo(m) and isPositivityBound(cmp.getAnOperand())
  )
  or
  exists(MethodCall mc, LambdaExpr l |
    mc.getTarget().getUndecoratedName().regexpMatch("GreaterThan(OrEqualTo)?|InclusiveBetween|ExclusiveBetween|Must") and
    l = mc.getQualifier().getAChild*() and
    l.getAChild*() = anAccessTo(m)
  )
}

module AmountToBalanceConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(MonetaryAmountMember m |
      not hasValidationAttribute(m) and
      not hasImperativeValidation(m) and
      n.asExpr() = anAccessTo(m)
    )
  }

  predicate isSink(DataFlow::Node n) {
    // balance += amount   /   balance -= amount
    exists(AssignArithmeticExpr op |
      op.getLeftOperand().(PropertyAccess).getTarget() instanceof BalanceProperty and
      n.asExpr() = op.getRightOperand()
    )
    or
    // balance = balance - amount
    exists(AssignExpr a, PropertyAccess lhs |
      lhs = a.getLeftOperand() and
      lhs.getTarget() instanceof BalanceProperty and
      a.getRightOperand().getAChild*().(PropertyAccess).getTarget() = lhs.getTarget() and
      n.asExpr() = a.getRightOperand()
    )
  }
}

module AmountFlow = TaintTracking::Global<AmountToBalanceConfig>;

import AmountFlow::PathGraph

from AmountFlow::PathNode source, AmountFlow::PathNode sink
where AmountFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Client-supplied amount $@ changes an account balance but is never checked to be positive.",
  source.getNode(), source.getNode().toString()
