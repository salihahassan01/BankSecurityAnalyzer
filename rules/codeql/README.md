# Custom CodeQL queries (C#)

Pack `demobank/banking-csharp-queries`, suite `suites/demobank.qls`. Requires CodeQL CLI ≥ 2.27 (`codeql/csharp-all` 7.x).

```bash
codeql database create db --language=csharp --source-root=src/BankApi --command="dotnet build BankApi.csproj --no-incremental"
codeql database analyze db rules/codeql/suites/demobank.qls --format=sarif-latest --output=custom.sarif
```

`DemoBank/Banking.qll` is the shared library. It never mentions DemoBank class names; it encodes
**ASP.NET Core conventions** (controllers, model binding, claims) and **banking vocabulary**
(accounts, balances, amounts, card numbers) so the rules transfer to other code bases.

## The queries in plain words

| Query (id `demobank/cs/…`) | CWE | Kind | What it looks for |
|---|---|---|---|
| `account-idor-missing-ownership` | 639, 862 | taint + reachability | An account reference from the request (route `id` on an account controller, `accountId`, `FromAccountId`, …) reaches a repository / DbContext call, **and** nothing reachable from that endpoint compares something with the logged-in user's id. |
| `unvalidated-monetary-amount` | 20, 1284 | taint | A client-supplied `decimal` amount is added to / subtracted from a `Balance`, and the amount is never checked to be positive anywhere (no `[Range]`, no `amount <= 0` guard, no FluentValidation rule). |
| `non-atomic-balance-update` | 362 | structural | `Balance -= x` (read-modify-write) in code that calls `SaveChanges`, with no transaction, no concurrency token on the entity and no atomic `ExecuteUpdate`. |
| `admin-endpoint-missing-role` | 862, 285 | structural | An action on an admin/back-office/operations controller or route whose `[Authorize]` names no role or policy. |
| `login-without-rate-limit` | 307 | structural | A login/token/OTP action without `[EnableRateLimiting]` or a global limiter, and with no lockout / failed-attempt logic reachable from it. |
| `ef-raw-sql-injection` | 89 | taint | Request data reaches the SQL text of `FromSqlRaw` / `ExecuteSqlRaw(Async)` / `SqlQueryRaw`. |
| `process-command-injection` | 78, 88 | taint | Request data reaches a `ProcessStartInfo` command line, `Process.Start` arguments, or any argument of a shell (`cmd /c`, `sh -c`). |
| `file-path-traversal` | 22 | taint | Request data reaches `File.*`, `FileStream`, `PhysicalFile`… without passing through `Path.GetFileName`. |
| `sensitive-data-logging` | 532, 359 | taint | A value named like a card number, CVV, password, secret or token reaches an `ILogger` call without a masking/hashing function in between. |
| `exception-details-exposed` | 209, 497 | taint | `ex.ToString()` / `StackTrace` / `InnerException` reaches a `ProblemDetails` field or an HTTP response write. |
| `insecure-jwt-validation` | 613, 347, 287 | structural | `TokenValidationParameters` with `ValidateLifetime`, `ValidateIssuerSigningKey`, `RequireSignedTokens`, … set to `false`. |
| `hardcoded-jwt-signing-key` | 798, 321 | taint | A string literal or string constant flows into `new SymmetricSecurityKey(...)`. |
| `unsafe-typenamehandling` | 502 | structural + flow | `JsonSerializerSettings.TypeNameHandling` ≠ `None` on a settings object that reaches `JsonConvert.DeserializeObject`. |
| `weak-password-hash` | 328, 916 | taint | A value named like a password reaches `MD5`/`SHA1`/single-pass SHA-2 hashing. |

### Key design decisions
- **Ownership check** = an `==`/`!=`/`Equals` where exactly one side carries the caller's identity
  (`User`, `FindFirst(ClaimTypes.NameIdentifier)`, `User.GetUserId()` — tracked interprocedurally, so a
  `userId` passed from the controller into a service still counts).
- **IDOR is not plain taint.** The flaw is the *absence* of a check, so the query combines a taint path
  (account id → data access) with a call-graph question (is any ownership check reachable from the endpoint?).
  This is coarse: a check on a *different* id in the same endpoint would hide a real IDOR (documented limitation).
- **Request DTOs** are inferred from action-parameter types; reading a property of one is user input.
- **Generic methods** must be matched with `getUndecoratedName()` — `getName()` of `FromSqlRaw<Transaction>`
  includes the type argument (this silently hid VULN-01 during development).
- **Consts** are inlined by C#, so there is no data flow from a `const` declaration; constant reads are sources.

`debug/` holds scratch diagnostic queries (git-ignored).
