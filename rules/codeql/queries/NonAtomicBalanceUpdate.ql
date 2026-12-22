/**
 * @name Balance updated with read-modify-write and no concurrency control
 * @description An account balance is changed with `Balance -= x` (read, modify, write) in code
 *              that later calls SaveChanges, but there is no database transaction, no
 *              optimistic-concurrency token on the entity and no atomic UPDATE. Two concurrent
 *              requests both read the old balance, so money can be spent twice.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.0
 * @precision low
 * @id demobank/cs/non-atomic-balance-update
 * @tags security
 *       banking
 *       concurrency
 *       external/cwe/cwe-362
 */

/*
 * CWE-362: Race condition (time-of-check / time-of-use on a balance).
 *
 * BAD:
 *   var acc = await db.Accounts.FindAsync(id);
 *   if (acc.Balance < amount) throw ...;
 *   acc.Balance -= amount;
 *   await db.SaveChangesAsync();
 *
 * GOOD (any one of):
 *   await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
 *   modelBuilder.Entity<Account>().Property(a => a.RowVersion).IsRowVersion();   // + handle DbUpdateConcurrencyException
 *   await db.Accounts.Where(a => a.Id == id && a.Balance >= amount)
 *                    .ExecuteUpdateAsync(s => s.SetProperty(a => a.Balance, a => a.Balance - amount));
 */

import csharp
import DemoBank.Banking

/** A call that commits EF Core changes. */
predicate isSaveChanges(Callable c) { c.getUndecoratedName().regexpMatch("SaveChanges(Async)?") }

/** A call that opens a transaction or performs an atomic set-based update. */
predicate isConcurrencyControlCall(Callable c) {
  c.getUndecoratedName().regexpMatch("BeginTransaction(Async)?|ExecuteUpdate(Async)?|UseTransaction|EnlistTransaction") or
  c.getDeclaringType().hasFullyQualifiedName("System.Transactions", "TransactionScope")
}

/** Holds if `entity` has an optimistic-concurrency token (attribute or fluent configuration). */
predicate hasConcurrencyToken(Class entity) {
  exists(Property p | p.getDeclaringType() = entity |
    p.getAnAttribute().getType().hasName(["ConcurrencyCheckAttribute", "TimestampAttribute"])
  )
  or
  exists(MethodCall mc |
    mc.getTarget().getUndecoratedName() = ["IsConcurrencyToken", "IsRowVersion"] and
    mc.getQualifier().getType().(ConstructedType).getATypeArgument() = entity
  )
}

/** A read-modify-write of a balance property. */
class BalanceReadModifyWrite extends Assignment {
  BalanceProperty prop;

  BalanceReadModifyWrite() {
    this.getLeftOperand().(PropertyAccess).getTarget() = prop and
    (
      this instanceof AssignArithmeticExpr
      or
      this.getRightOperand().getAChild*().(PropertyAccess).getTarget() = prop
    )
  }

  BalanceProperty getProperty() { result = prop }
}

/** Holds if `m` is called (transitively) from a callable that also commits and lacks concurrency control. */
predicate unprotectedCommitContext(Callable m) {
  exists(Callable root |
    reaches(root, m) and
    exists(Callable save | reaches(root, save) and isSaveChanges(save)) and
    not exists(Callable cc | reaches(root, cc) and isConcurrencyControlCall(cc))
  )
}

from BalanceReadModifyWrite w, Class entity
where
  entity = w.getProperty().getDeclaringType() and
  not hasConcurrencyToken(entity) and
  unprotectedCommitContext(w.getEnclosingCallable()) and
  // the enclosing method itself must not open a transaction either
  not exists(Callable cc | reaches(w.getEnclosingCallable(), cc) and isConcurrencyControlCall(cc))
select w,
  "Read-modify-write of '" + entity.getName() + "." + w.getProperty().getName() +
    "' is committed without a transaction, concurrency token or atomic update (lost-update / double-spend race)."
