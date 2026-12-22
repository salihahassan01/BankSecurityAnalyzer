/**
 * Shared, banking-aware building blocks for the DemoBank queries.
 *
 * Nothing in here refers to DemoBank class names. Everything is phrased in terms of
 * ASP.NET Core conventions (controllers, model binding, claims) and banking vocabulary
 * (accounts, balances, amounts, card numbers), so the same rules can be pointed at any
 * ASP.NET Core banking/fintech code base.
 */

import csharp
private import semmle.code.csharp.dataflow.DataFlow
private import semmle.code.csharp.security.dataflow.flowsources.FlowSources

/* ------------------------------------------------------------------ */
/*  ASP.NET Core structure                                             */
/* ------------------------------------------------------------------ */

/** A class deriving from `Microsoft.AspNetCore.Mvc.ControllerBase`. */
class ApiController extends Class {
  ApiController() {
    this.getABaseType+().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "ControllerBase") and
    not this.isAbstract()
  }

  /** Gets a public, non-static method that MVC exposes as an action. */
  ActionMethod getAnAction() { result.getDeclaringType() = this }
}

/** A public instance method of a controller, i.e. an HTTP endpoint. */
class ActionMethod extends Method {
  ActionMethod() {
    this.getDeclaringType() instanceof ApiController and
    this.isPublic() and
    not this.isStatic() and
    not this.getAnAttribute().getType().hasName("NonActionAttribute")
  }

  ApiController getController() { result = this.getDeclaringType() }

  /** Gets the route template(s) of this action and its controller, concatenated loosely. */
  string getARouteText() {
    exists(Attribute a |
      a = [this.getAnAttribute(), this.getController().getAnAttribute()] and
      a.getType().getName().regexpMatch("(Route|Http(Get|Post|Put|Patch|Delete))Attribute") and
      result = a.getArgument(0).getValue()
    )
  }
}

/** A parameter of an action method: bound from route, query, body, form or header. */
class ActionParameter extends Parameter {
  ActionParameter() {
    this.getCallable() instanceof ActionMethod and
    not this.getType().hasFullyQualifiedName("System.Threading", "CancellationToken")
  }
}

/**
 * A type that MVC model-binds from the request (a DTO), i.e. the type of an action
 * parameter, or a type nested inside one (one level deep is enough in practice).
 */
class RequestDto extends ValueOrRefType {
  RequestDto() {
    this.fromSource() and
    (
      this = any(ActionParameter p).getType()
      or
      exists(RequestDto outer, Property p |
        p.getDeclaringType() = outer and
        (
          p.getType() = this
          or
          p.getType().(ConstructedType).getATypeArgument() = this
        )
      )
    )
  }
}

/** A read of a property of a request DTO, e.g. `request.FromAccountId`. */
class DtoPropertyRead extends PropertyRead {
  DtoPropertyRead() { this.getTarget().getDeclaringType() instanceof RequestDto }
}

/**
 * Taint step: if a DTO object is tainted, reading one of its properties is tainted.
 * The standard library already does this for some sources; making it explicit keeps
 * the queries independent of that.
 */
predicate dtoPropertyStep(DataFlow::Node pred, DataFlow::Node succ) {
  exists(DtoPropertyRead read |
    pred.asExpr() = read.getQualifier() and
    succ.asExpr() = read
  )
}

/**
 * User-controlled input reaching the application: the standard CodeQL remote sources
 * plus every action parameter (any binding source) and every DTO property read.
 */
class UserInput extends DataFlow::Node {
  UserInput() {
    this instanceof ActiveThreatModelSource
    or
    this.asParameter() instanceof ActionParameter
    or
    this.asExpr() instanceof DtoPropertyRead
  }
}

/** Values of these types cannot carry an injection payload. */
predicate isSafeScalarType(Type t) {
  t instanceof SimpleType or
  t instanceof BoolType or
  t instanceof Enum or
  t.(Struct).hasFullyQualifiedName("System", ["Guid", "DateTime", "DateOnly", "DateTimeOffset", "TimeSpan"]) or
  t.(NullableType).getUnderlyingType() instanceof SimpleType or
  t.(NullableType).getUnderlyingType() instanceof Enum
}

/* ------------------------------------------------------------------ */
/*  Who is calling? (identity)                                         */
/* ------------------------------------------------------------------ */

/**
 * An expression that yields the authenticated principal or a claim from it:
 * `User`, `HttpContext.User`, `User.FindFirst(...)`, `User.FindFirstValue(...)`,
 * `User.Identity.Name`, `User.GetUserId()` (any extension on ClaimsPrincipal).
 */
class IdentityExpr extends Expr {
  IdentityExpr() {
    this.(PropertyAccess).getTarget().getType().hasFullyQualifiedName("System.Security.Claims", "ClaimsPrincipal")
    or
    exists(MethodCall mc | mc = this |
      mc.getTarget().getDeclaringType().hasFullyQualifiedName("System.Security.Claims", "ClaimsPrincipal") and
      mc.getTarget().getUndecoratedName().regexpMatch("FindFirst(Value)?|FindAll|HasClaim")
      or
      // Extension methods such as User.GetUserId(), User.FindFirstValue(...)
      mc.getTarget().(ExtensionMethod).getExtendedType().hasFullyQualifiedName("System.Security.Claims", "ClaimsPrincipal")
    )
    or
    this.(PropertyAccess).getTarget().hasName("Name") and
    this.(PropertyAccess).getQualifier().getType().hasFullyQualifiedName("System.Security.Principal", "IIdentity")
  }
}

/** Data flow of the caller's identity into other expressions (incl. across calls). */
private module IdentityFlowConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof IdentityExpr }

  predicate isSink(DataFlow::Node n) { exists(n.asExpr()) }
}

module IdentityFlow = TaintTracking::Global<IdentityFlowConfig>;

/** Holds if `e` carries (a value derived from) the authenticated user's identity. */
predicate isIdentityDerived(Expr e) {
  e instanceof IdentityExpr
  or
  IdentityFlow::flowToExpr(e)
}

/**
 * An *ownership check*: a comparison in which exactly one side is derived from the
 * caller's identity, e.g. `account.OwnerId != User.GetUserId()` or `ownerId == userId`
 * where `userId` was passed down from the controller.
 */
class OwnershipCheck extends Expr {
  OwnershipCheck() {
    exists(Expr a, Expr b |
      (
        this.(EqualityOperation).getLeftOperand() = a and this.(EqualityOperation).getRightOperand() = b
        or
        this.(EqualityOperation).getLeftOperand() = b and this.(EqualityOperation).getRightOperand() = a
        or
        exists(MethodCall eq | eq = this and eq.getTarget().hasName("Equals") |
          a = eq.getQualifier() and b = eq.getArgument(0)
          or
          a = eq.getArgument(0) and b = eq.getArgument(1)
        )
      ) and
      isIdentityDerived(a) and
      not isIdentityDerived(b)
    )
  }
}

/* ------------------------------------------------------------------ */
/*  Call graph helpers                                                 */
/* ------------------------------------------------------------------ */

/** Holds if `caller` directly calls `callee` (static target or runtime dispatch target). */
predicate callsDirect(Callable caller, Callable callee) {
  exists(Call c | c.getEnclosingCallable() = caller |
    callee = c.getTarget() or callee = c.getARuntimeTarget()
  )
}

/** Holds if `callee` is `caller` or transitively reachable from it. */
predicate reaches(Callable caller, Callable callee) { callsDirect*(caller, callee) }

/* ------------------------------------------------------------------ */
/*  Banking vocabulary                                                 */
/* ------------------------------------------------------------------ */

/**
 * Holds if `name` names a reference to an account the *caller* acts on (the debited /
 * viewed account), as opposed to a payee/destination account.
 */
bindingset[name]
predicate isOwnedAccountRefName(string name) {
  name.regexpMatch("(?i)(from|source|src|debit|my|own)?_?(account|acct|wallet|card|loan|pocket)_?(id|no|num|number|ref)?") and
  not name.regexpMatch("(?i)(to|target|dest|destination|payee|beneficiary|counterparty|recipient).*")
}

/** A controller whose resource is an account-like object (route ids refer to accounts). */
predicate isAccountResourceController(ApiController c) {
  c.getName().regexpMatch("(?i).*(account|wallet|card|loan|pocket|statement)s?Controller")
}

/**
 * A client-supplied reference to an account: an action parameter or DTO property
 * named like an owned-account reference, or the `id` route value of an account controller.
 */
class ClientAccountRef extends DataFlow::Node {
  ClientAccountRef() {
    exists(ActionParameter p | this.asParameter() = p |
      isOwnedAccountRefName(p.getName())
      or
      p.getName().regexpMatch("(?i)id") and isAccountResourceController(p.getCallable().getDeclaringType())
    )
    or
    exists(DtoPropertyRead r | this.asExpr() = r | isOwnedAccountRefName(r.getTarget().getUndecoratedName()))
  }

  /** Gets the controller action through which the reference enters the application. */
  ActionMethod getAnEntryAction() {
    result = this.asParameter().getCallable()
    or
    exists(DtoPropertyRead r, ActionParameter p |
      this.asExpr() = r and
      p.getType() = r.getTarget().getDeclaringType() and
      result = p.getCallable() and
      reaches(result, r.getEnclosingCallable())
    )
  }
}

/** A type that is persisted through EF Core: it is the element type of a `DbSet<T>`. */
class PersistedEntity extends Class {
  PersistedEntity() {
    exists(Property p, ConstructedType dbset |
      p.getType() = dbset and
      dbset.getUnboundGeneric().hasFullyQualifiedName("Microsoft.EntityFrameworkCore", "DbSet`1") and
      dbset.getTypeArgument(0) = this
    )
  }
}

/** A data-access call: repository/store/DAO/DbContext/DbSet methods. */
class DataAccessCall extends Call {
  DataAccessCall() {
    exists(ValueOrRefType t | t = this.getTarget().getDeclaringType() |
      t.getUndecoratedName().regexpMatch("(?i)I?.*(repository|repo|store|dao|dbcontext|gateway)")
      or
      t.(ConstructedType).getUnboundGeneric().hasFullyQualifiedName("Microsoft.EntityFrameworkCore", "DbSet`1")
      or
      t.getABaseType*().hasFullyQualifiedName("Microsoft.EntityFrameworkCore", "DbContext")
    ) and
    not this.getTarget().getUndecoratedName().regexpMatch("(?i)(save|add|attach|dispose).*")
  }
}

/** A property holding money owned by a customer (balance-like). */
class BalanceProperty extends Property {
  BalanceProperty() {
    this.getName().regexpMatch("(?i).*(balance|funds|available|ledger)") and
    this.getType() instanceof DecimalType
  }
}

/** A client-supplied monetary amount: a decimal action parameter or DTO property. */
class MonetaryAmountMember extends Declaration {
  MonetaryAmountMember() {
    (
      this.(Property).getDeclaringType() instanceof RequestDto
      or
      this instanceof ActionParameter
    ) and
    this.getName().regexpMatch("(?i).*(amount|sum|value|price|total|payment)") and
    (
      this.(Property).getType() instanceof DecimalType or
      this.(Parameter).getType() instanceof DecimalType
    )
  }
}

/* ------------------------------------------------------------------ */
/*  Sensitive data                                                     */
/* ------------------------------------------------------------------ */

/** Holds if `name` names payment-card data, credentials or bearer secrets. */
bindingset[name]
predicate isSensitiveName(string name) {
  name.regexpMatch("(?i).*(card_?number|^pan$|primary_?account_?number|cvv|cvc|cvv2|card_?security|pin_?code|^pin$)") or
  name.regexpMatch("(?i).*(password|passwd|passphrase|secret|api_?key|private_?key)") or
  name.regexpMatch("(?i).*(access_?token|refresh_?token|bearer|id_?token|session_?token|^token$|jwt)")
}

/** Calls that make sensitive values safe to log (masking, hashing, truncation). */
class SensitiveDataSanitizer extends Call {
  SensitiveDataSanitizer() {
    this.getTarget().getUndecoratedName().regexpMatch("(?i).*(mask|redact|obfuscate|truncate|last4|lastfour|hash|anonymi[sz]e).*")
  }
}
