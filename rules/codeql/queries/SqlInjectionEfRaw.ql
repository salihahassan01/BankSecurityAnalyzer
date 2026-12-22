/**
 * @name SQL injection through EF Core raw SQL APIs
 * @description Request data (action parameters or DTO properties, possibly passed through
 *              services and repositories) is concatenated or interpolated into the SQL string
 *              given to FromSqlRaw / ExecuteSqlRaw / SqlQueryRaw. Use FromSql / FromSqlInterpolated
 *              or {0}-style placeholders with a parameter array instead.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.1
 * @precision high
 * @id demobank/cs/ef-raw-sql-injection
 * @tags security
 *       external/cwe/cwe-089
 */

/*
 * CWE-89: SQL injection.
 *
 * BAD:   db.Transactions.FromSqlRaw("SELECT * FROM T WHERE Description LIKE '%" + search + "%'");
 *        db.Database.ExecuteSqlRaw($"UPDATE Accounts SET Status='Frozen' WHERE No LIKE '{prefix}%'");
 * GOOD:  db.Transactions.FromSqlInterpolated($"SELECT * FROM T WHERE Reference = {reference}");
 *        db.Database.ExecuteSqlRaw("UPDATE Accounts SET Status = {0} WHERE Id = {1}", status, id);
 */

import csharp
import DemoBank.Banking

/** The SQL-text argument of an EF Core raw-SQL API. */
class EfRawSqlArgument extends Expr {
  EfRawSqlArgument() {
    exists(MethodCall mc, Method m | m = mc.getTarget() |
      m.getUndecoratedName().regexpMatch("FromSqlRaw|ExecuteSqlRaw(Async)?|SqlQueryRaw") and
      m.getDeclaringType().getNamespace().getFullName().matches("Microsoft.EntityFrameworkCore%") and
      // The SQL text is the only string-typed argument (the others are the DbSet/DatabaseFacade
      // receiver, an optional parameter array and a CancellationToken).
      this = mc.getAnArgument() and
      this.getType() instanceof StringType
    )
  }
}

module RawSqlConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n instanceof UserInput }

  predicate isSink(DataFlow::Node n) { n.asExpr() instanceof EfRawSqlArgument }

  predicate isBarrier(DataFlow::Node n) { isSafeScalarType(n.getType()) }

  predicate isAdditionalFlowStep(DataFlow::Node pred, DataFlow::Node succ) { dtoPropertyStep(pred, succ) }
}

module RawSqlFlow = TaintTracking::Global<RawSqlConfig>;

import RawSqlFlow::PathGraph

from RawSqlFlow::PathNode source, RawSqlFlow::PathNode sink
where RawSqlFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Raw SQL built from $@ (use parameters or FromSqlInterpolated).",
  source.getNode(), "user input"
