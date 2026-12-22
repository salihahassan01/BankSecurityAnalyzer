# Assurance case: DemoBank API (fixed version)

> **Scope and status.** This assurance case argues about `src/BankApi.Fixed`, an educational API for a fictional bank.
> It maps controls to OWASP ASVS 4.0.3 and *relates* them to PCI DSS v4.0.1 requirements to show how evidence would be
> organised. **It does not claim compliance with ASVS, PCI DSS or any other standard.** No assessor reviewed it, the
> evidence covers one code base at one commit, and several requirements are explicitly out of scope (see *Residual risks*).
> `src/BankApi` (the intentionally vulnerable twin) is out of scope: no claim is made about it.

## 1. Top-level claim and structure

The argument uses Goal Structuring Notation (GSN): **goals** (claims), **strategies** (how a claim is broken down),
**context** and **assumptions**, and **solutions** (evidence). In the diagram, goals are rectangles, strategies are
parallelograms, solutions are circles and context or assumptions are rounded boxes.

```mermaid
flowchart TD
    G0["G0: The DemoBank API protects customer funds and data<br/>against the threats in docs/threat_model.md"]
    C0(["C0: Scope = src/BankApi.Fixed at this commit;<br/>internet-facing REST API, JWT bearer auth"])
    A0(["A0: TLS terminated by a gateway; database not<br/>reachable from the internet; secrets injected<br/>by the platform"])
    S0[/"S0: Argue over the five security properties a<br/>banking API must uphold"/]

    G1["G1: Only genuine customers and staff<br/>authenticate (authentication)"]
    G2["G2: Users can only act on their own<br/>resources and roles (authorization)"]
    G3["G3: Untrusted input cannot change program<br/>or query semantics (input handling)"]
    G4["G4: Credentials, card data and internals<br/>are not disclosed (data protection)"]
    G5["G5: Money moves only as authorised,<br/>exactly once (transfer integrity)"]

    S1[/"S1: Argue per flaw class: each planted flaw<br/>is fixed and the fix is verified twice"/]
    Sn1(("Sn1: Defense tests<br/>tests/.../Defenses"))
    Sn2(("Sn2: Exploit tests prove<br/>the attacks were real"))
    Sn3(("Sn3: Static analysis gate:<br/>0 open high findings"))
    Sn4(("Sn4: Reviewed FPs<br/>accepted_findings.csv"))
    D1(["Defeater: custom rules found 1/7 holdout<br/>flaws - absence of findings is weak evidence"])

    G0 --- C0
    G0 --- A0
    G0 --> S0
    S0 --> G1 & G2 & G3 & G4 & G5
    G1 & G2 & G3 & G4 & G5 --> S1
    S1 --> Sn1 & Sn2 & Sn3
    Sn3 --- Sn4
    Sn3 -.- D1
```

Each sub-claim is developed in section 3 with its own evidence table. Evidence is regenerated with:

```bash
dotnet test BankSecurityAnalyzer.sln                                       # Sn1 + Sn2
python evaluation/run_tools.py --target fixed                              # Sn3 (+ evaluation/results/fixed_summary.md)
```

## 2. Evidence types

| Id | Evidence | Strength | Where |
|---|---|---|---|
| Sn1 | **Defense tests**: each exploit is replayed against the fixed app and must be blocked; most also check that the legitimate use still works | Strong for the tested attack; says nothing about untested variants | `tests/BankApi.Tests/Defenses/` (44 tests) |
| Sn2 | **Exploit tests** against the vulnerable twin: the same attack demonstrably works there, so the defense test is not vacuous | Strong | `tests/BankApi.Tests/Exploits/` (27 tests) |
| Sn3 | **Static analysis**: frozen custom CodeQL + Semgrep rules and default CodeQL / Semgrep rulesets report **0 open results with security-severity ≥ 7.0** | Weak to moderate (see defeater D1) | `evaluation/results/fixed_summary.md`, CI job `security-gate` |
| Sn4 | **Reviewed false positives**: every remaining high result has a written justification and the test that proves the code safe | Moderate; human judgement | `assurance/accepted_findings.csv` |
| Sn5 | **Code review** of the `FIX-XX` comments against the corresponding `VULN-XX` in the vulnerable twin | Moderate | `grep -rn "FIX-" src/BankApi.Fixed` |

**Defeater D1 (why Sn3 alone is not enough).** On the holdout set the frozen custom rules each found only 1 of 7
flaws, and three holdout flaws were found by no configuration at all (`evaluation/results/summary.md`). "No findings"
therefore does not mean "no flaws". The argument rests mainly on Sn1 and Sn2; Sn3 is supporting evidence and a
regression tripwire.

## 3. Sub-claims

ASVS ids are OWASP ASVS **4.0.3**; PCI DSS ids are **v4.0.1** and are given as related requirements only.

### G1: Authentication

| Claim | Control in `src/BankApi.Fixed` | ASVS | PCI DSS (related) | Evidence |
|---|---|---|---|---|
| G1.1 Passwords cannot be recovered from a database dump | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt per password (`Services/PasswordHasher.cs`, FIX-10) | 2.4.1, 2.4.2, 2.4.3 | 8.3.2 | Sn1 `Defense10PasswordHashTests`; Sn3 `weak-password-hash` silent |
| G1.2 Online guessing is throttled | Per-address rate limit on `/api/auth/login` (10/min) and per-account lockout after 5 failures for 30 min (FIX-12) | 2.2.1 | 8.3.4 | Sn1 `Defense12LoginLockoutTests`, `Defense12LoginRateLimitTests`; Sn4 (rule bug on action-level attribute) |
| G1.3 Tokens cannot be forged | No signing key in source; host refuses to start without a ≥ 256-bit key from the environment (FIX-07) | 2.10.4, 3.5.3 | 8.6.2 | Sn1 `Defense07JwtKeyNotHardcodedTests` (forged token → 401, key-less host fails to start) |
| G1.4 Stolen tokens expire | `ValidateLifetime`, `RequireExpirationTime`, 30 s skew, HS256 only, 1 h lifetime (FIX-08) | 3.5.3 | 8.2.8 (partially, see R4) | Sn1 `Defense08TokenLifetimeTests` (expired → 401, valid → 200) |
| G1.5 Login does not reveal which accounts exist | Same error and the same hashing work for unknown e-mails and lockouts | 2.2.1 (anti-automation) | n/a | Code review (Sn5) |

### G2: Authorization

| Claim | Control | ASVS | PCI DSS (related) | Evidence |
|---|---|---|---|---|
| G2.1 Customers only read and change their own accounts, cards, payments | Ownership compared with the token's user id before any account, card or standing order is read or changed (FIX-04, 05, 19, 20); scheduled-payment lookups filtered by owner | 4.1.1, 4.2.1 | 7.2.1, 7.2.2 | Sn1 `Defense04`, `Defense05`, `Defense19`, `Defense20`; SAFE-03/04/12/13 safe-path tests |
| G2.2 Staff-only functions require a staff role | `[Authorize(Roles = Admin)]` on the admin controller, `Roles.Staff` on the support desk (FIX-06, 21) | 4.1.3, 4.1.5 | 7.2.1 | Sn1 `Defense06AdminRoleTests`, `Defense21SupportLookupRoleTests` (customer → 403, staff → 200) |
| G2.3 Access control fails closed | Authorization fallback policy requires an authenticated user for every endpoint that does not opt out; anonymous endpoints are explicit (`[AllowAnonymous]` on login, register, public forms, health, OpenAPI document) | 4.1.5 | 7.2.1 | Code review (Sn5) of `Program.cs`; every exploit and defense test runs through the policy |

### G3: Input handling

| Claim | Control | ASVS | PCI DSS (related) | Evidence |
|---|---|---|---|---|
| G3.1 No SQL injection | LINQ / parameters everywhere (FIX-01, 02); the one dynamic `ORDER BY` is an enum mapped to constant column names (FIX-22) | 5.3.4, 5.1.3 | 6.2.4 | Sn1 `Defense01`, `Defense02`, `Defense22`; Sn3 `cs/sql-injection`, `ef-raw-sql-injection` silent |
| G3.2 No OS command injection | No shell; converter started directly with `ArgumentList`; title length and control characters limited (FIX-03) | 5.3.8 | 6.2.4 | Sn1 `Defense03`; Sn3 `cs/command-line-injection`, `process-command-injection` silent |
| G3.3 No path traversal | Directory parts stripped and resolved paths confined to the caller's folder (FIX-16); archive entries confined, count and size limited (FIX-25) | 12.3.1, 12.1.2 | 6.2.4 | Sn1 `Defense16`, `Defense25`; Sn4 (CodeQL does not model the guard) |
| G3.4 No insecure deserialization | System.Text.Json without polymorphic type handling (FIX-09); Newtonsoft only with `TypeNameHandling.None` (SAFE-10) | 5.5.3 | 6.2.4 | Sn1 `Defense09`; Sn3 `unsafe-typenamehandling` silent |
| G3.5 Business values are range-checked | Positive, bounded amounts via `[Range]` and service guards (FIX-13, 23) | 5.1.4, 11.1.5 | 6.2.4 | Sn1 `Defense13`, `Defense23` |

### G4: Data protection

| Claim | Control | ASVS | PCI DSS (related) | Evidence |
|---|---|---|---|---|
| G4.1 No full card numbers in logs or responses | Only `CardMasking.Mask` output is logged or returned (FIX-15) | 7.1.1 | 3.4.1 | Sn1 `Defense15CardNumberNotLoggedTests` |
| G4.2 No credentials in logs | Tokens (FIX-18) and password-change requests (FIX-24) are never logged; events are logged by user id | 7.1.1 | 8.3.2 | Sn1 `Defense18`, `Defense24` |
| G4.3 No secrets in source control | Connection string, JWT key and API key come from the environment or a secret store (FIX-07, 11) | 2.10.4, 6.4.1 | 8.6.2 | Sn1 `Defense11NoSecretsInConfigurationTests`; Semgrep `config-secrets` silent |
| G4.4 Errors do not reveal internals | Generic problem document with a trace id; exception details only in the server log (FIX-17) | 7.4.1 | 6.2.4 | Sn1 `Defense17ExceptionDetailsHiddenTests` (injected exception with a fake connection string) |

### G5: Transfer integrity

| Claim | Control | ASVS | PCI DSS (related) | Evidence |
|---|---|---|---|---|
| G5.1 Only the owner debits an account | G2.1 applied to transfers and SEPA payments (FIX-04; ownership check in `PaymentService`) | 4.2.1 | 7.2.1 | Sn1 `Defense04TransferIdorTests` |
| G5.2 Amounts cannot be negative or zero | FIX-13, FIX-23 | 5.1.4, 11.1.5 | 6.2.4 | Sn1 `Defense13`, `Defense23` |
| G5.3 Concurrent requests cannot spend the same balance twice | `Account.ConcurrencyStamp` is an EF Core concurrency token, renewed on every balance or status change (including `ExecuteUpdate` paths); conflicts return 409 (FIX-14) | 11.1.6 | 6.2.4 | Sn1 `Defense14BalanceRaceConditionTests` (8 parallel full-balance transfers → at most 1 succeeds, balance consistent); Sn4 (rule bug on fluent configuration) |
| G5.4 Transfers are rate-limited | `transfers` policy on transfers and external payments | 11.1.4 | n/a | Code review (Sn5) |

## 4. Assumptions (A0)

1. TLS (HTTPS) is terminated by a gateway or ingress in front of the API; the API itself listens on plain HTTP.
2. The database is reachable only from the API's network segment.
3. Secrets (`Jwt__Key`, `ConnectionStrings__BankDb`, `Payments__ApiKey`) are injected by the platform's secret store,
   and access to that store is controlled.
4. Staff accounts are provisioned through a controlled process (there is no self-service staff role).

If an assumption does not hold, the claims that depend on it (G1.3, G4.3 for 3; G2.2 for 4; all claims for 1–2)
must be re-argued.

## 5. Residual risks and undeveloped goals

These are **known gaps**. They are listed so that nobody reads the case as stronger than it is.

| Id | Gap | Related requirement | Why it is open |
|---|---|---|---|
| R1 | Card numbers are stored **unencrypted** in the database (masked only in logs and responses) | PCI DSS 3.5.1; ASVS 6.1.1 | Column-level encryption / tokenisation is outside the study's scope |
| R2 | No multi-factor authentication | PCI DSS 8.4.2; ASVS 2.7–2.8 | Out of scope |
| R3 | No token revocation or logout; a stolen token stays valid for up to 1 hour | ASVS 3.3.1 | Stateless JWT without a deny-list |
| R4 | No idle-session timeout (PCI DSS 8.2.8 asks for re-authentication after 15 minutes idle) | PCI DSS 8.2.8 | Token lifetime is absolute, not idle-based |
| R5 | No tamper-evident audit trail (logs are application logs) | PCI DSS 10.2, 10.3; ASVS 7.3 | Out of scope |
| R6 | Log forging (CWE-117) is still reported 4× by default CodeQL (request path, transfer reference and operator e-mail written as log parameters) | ASVS 7.3.1 | Structured logging limits the impact; output encoding of log sinks is not configured |
| R7 | Lockout can be abused to lock a victim out (denial of service) | ASVS 2.2.1 (note) | Trade-off accepted; mitigated by the per-address rate limit |
| R8 | Evidence covers only the attacks that were planted and tested (D1) | n/a | Inherent to the method; independent penetration testing would be the next step |
| R9 | The CI gate depends on a reviewed accepted-findings list, matched by rule, file and line | n/a | Moving code changes line numbers, so a re-review is forced (fails closed) |

## 6. How to maintain this case

- A new endpoint needs a defense test for every applicable claim (G1–G5) before it is merged. The CI `security-gate`
  must stay green without new entries in `accepted_findings.csv`, unless a reviewer adds one with evidence.
- When a rule is improved after the study (rules v2), the rule bugs recorded in `accepted_findings.csv` should
  disappear. The evaluation numbers in `evaluation/results/` stay tied to `rules-frozen-v1`.
