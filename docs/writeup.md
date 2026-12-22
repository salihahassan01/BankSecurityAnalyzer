# Teaching static analysis to think like a bank: custom CodeQL and Semgrep rules for a .NET banking API

*Project write-up. Code, data and every number below: this repository.*

## Abstract

Default static-analysis rulesets find injection flaws well, but banking APIs often fail in ways that involve no
dangerous API at all: a missing ownership check, a negative amount, a race on a balance. I built a deliberately
vulnerable ASP.NET Core banking API with 25 planted flaws and 14 safe look-alikes, wrote 14 custom CodeQL queries
and 16 Semgrep rules that encode ASP.NET Core conventions and banking vocabulary, and compared them with the default
CodeQL and Semgrep rulesets under a pre-registered scoring rule. On the 18 development flaws the custom rules reached
94–100% recall against 6–33% for the defaults, and they were the only rules to find any access-control or
business-logic flaw. On 7 holdout flaws written after the rules were frozen, however, each custom tool found only one.
The custom rules close a real gap, but in their current form they recognise *shapes*, not *meaning*. I then fixed
all 25 flaws, proved each fix with a test that replays the original exploit, turned the rules into a CI gate, and
organised the evidence in an assurance case that explicitly does not claim compliance.

## 1. Motivation

Broken object-level authorization (IDOR / BOLA) has been the top entry of the OWASP API Security Top 10 since its
first edition. In a bank it means one customer reading or moving another customer's money. Yet when I ran the
default CodeQL suite on my test API, it found none of the access-control flaws. That is not surprising. Most SAST
rules ask *"does untrusted data reach a dangerous function?"*, and a database lookup by id is not dangerous in
itself. What is wrong is that **nothing compares the account's owner with the logged-in user**. The flaw is the
absence of code.

This led to my research question:

> *Can custom, banking-aware static analysis rules detect security flaws in a .NET banking API that default CodeQL
> and Semgrep rulesets miss, especially access-control and business-logic flaws?*

## 2. Method

### 2.1 A realistic vulnerable target

I wrote "DemoBank", a fictional bank's REST API in ASP.NET Core 10 with EF Core: 12 controllers and about 2,500
lines of C#. It is layered the way production code is (controllers → services → repositories, dependency injection,
async with cancellation tokens, records for DTOs). Toy code would make detection artificially easy, because
production flaws hide behind indirection: the account id arrives in a controller, passes through a service and is
used in a repository two calls away.

The app contains **18 development flaws** across 13 vulnerability classes, from SQL and command injection to IDOR,
a missing admin role, negative transfer amounts, a balance race condition, unsafe JSON deserialization, MD5
passwords, card numbers and tokens in logs, and secrets in configuration. It also contains **14 safe look-alikes**:
code that resembles a flaw but is correct, such as an ownership check one call away in a service, `FromSqlInterpolated`
instead of `FromSqlRaw`, or MD5 used only as an HTTP ETag. Every flaw has a marker comment
(`// VULN-07: ... (CWE-798)`), a row in `ground_truth.csv` with exact lines and CWE, and an **xUnit exploit test**
that proves it is exploitable. For example, Alice transfers money out of Bob's account, and eight parallel requests
spend the same balance more than once.

### 2.2 Banking-aware rules

The core of the work is a shared CodeQL library, `Banking.qll`, that never mentions DemoBank class names. Instead it
encodes two kinds of knowledge:

- **ASP.NET Core conventions**: what an action method is, which parameters and DTO properties are model-bound from the
  request, and which expressions carry the caller's identity (`User`, `FindFirst(ClaimTypes.NameIdentifier)`, a
  `GetUserId()` extension, or a `userId` passed down to a service).
- **Banking vocabulary**: what an owned-account reference looks like (`accountId`, `FromAccountId`, a route `id` on
  an accounts controller, but not `ToAccountNumber`), what a balance is, and what a client-supplied monetary amount is.

On top of this, the IDOR query combines two questions that plain taint tracking cannot express together. First,
*does a client account reference flow into a data-access call?* Second, *is any ownership check, meaning a comparison
in which exactly one side derives from the caller's identity, reachable from that endpoint?* Only if the first is
true and the second false is a result reported. Other queries look for a client `decimal` amount that changes a
`Balance` without any positivity guard, a `Balance -= x` committed without a transaction or concurrency token, an
admin-style controller whose `[Authorize]` names no role, and taint into EF Core raw-SQL APIs, process start-up,
file paths and loggers. I mirrored the most important rules in Semgrep, whose open-source engine only analyses one
function at a time, so the mirrors look for the vulnerable *shape* at the place where it occurs.

Two development bugs taught me how fragile this is. For a generic call such as `FromSqlRaw<Transaction>`, CodeQL's
`getName()` includes the type argument, so my exact-name check silently missed the SQL injection until I switched
to `getUndecoratedName()`. And C# inlines `const` strings, so a hard-coded key has no data flow from its declaration;
constant reads had to become sources.

### 2.3 Freeze, then holdout

Rules developed against a test set will fit that test set. To estimate generalisation I **froze the rules** (git
tag, SHA-256 manifest checked by every evaluation run) and only then wrote **7 holdout flaws** in the same classes but
in shapes I had not designed the rules for:

- IDOR on standing orders and cards instead of accounts
- a support-desk controller missing a staff role, not named "admin"
- SQL injection through ADO.NET `CommandText` in an `ORDER BY`
- a negative amount through `ExecuteUpdate` instead of `-=`
- a password logged inside a request record
- Zip Slip in a document upload

Each has an exploit test.

### 2.4 Pre-registered scoring

Before any tool ran I fixed the matching rule. A result matches a ground-truth row if it is in the same file, if
its primary location or any code-flow location falls within three lines of the flaw (or in a listed alternative
location such as a shared sink), and if its CWE belongs to the flaw's CWE family. A flaw counts once however many
results hit it. A result that matches only a safe look-alike, or nothing at all, is a false positive. Unmatched
results are triaged by hand and reported, never relabelled. The default rulesets were fixed in advance: CodeQL
`security-extended` and Semgrep `p/csharp` plus `p/secrets`. As an external sanity check I ran all configurations
on 2,356 test cases from NIST's Juliet C# 1.3 suite.

## 3. Results

| Configuration | Dev recall (18) | Holdout recall (7) | FP | F1 |
|---|---|---|---|---|
| CodeQL default | 6/18 | 2/7 | 9 | 0.38 |
| CodeQL custom | 17/18 | 1/7 | 0 | 0.84 |
| Semgrep default | 1/18 | 1/7 | 0 | 0.15 |
| Semgrep custom | 18/18 | 1/7 | 0 | 0.86 |
| All four combined | 18/18 | 4/7 | 9 | 0.79 |

By class, the contrast is starkest where the research question pointed. The default rulesets found **0 of 6
access-control flaws** and **0 of 4 business-logic flaws** (negative amounts, the race, brute force). The custom
rules found 4 of 6 and 3 of 4. In total, 13 flaws were found by a custom rule and by no default ruleset. Default
CodeQL was strong on classic taint: it found all three SQL injections, both path traversals and the command injection.

On Juliet the picture evens out. Custom CodeQL reached 22.3% recall against 24.4% for default CodeQL, with the same
0.6% false-positive rate. It was better on path traversal and worse on SQL injection, because it only models EF
Core. Custom Semgrep scored 0%, because its patterns require ASP.NET controllers. Default Semgrep reached 28.3%
recall, but it flagged the *safe* half of 26% of test cases, because it matches patterns without following data.

## 4. Discussion

**The gap is real.** Access control and business logic are invisible to rules that look for dangerous sinks. A
modest amount of domain knowledge (what an account reference is, what identity looks like, what a balance is) is
enough to find them, with no false positives on look-alikes designed to fool exactly those rules.

**But the rules learned shapes, not meaning.** Holdout recall of 1/7 per tool is the most important number in this
project. The support controller was missed because the role rule looks for "admin" in names. The negative payment
was missed because the amount rule looks for `-=`. The logged password was missed because the logging rule looks
for sensitive *names* at the call site, and the argument was called `request`. Each miss is easy to patch, and that
is precisely the trap: patching against the holdout would have produced another perfect, meaningless score. Truly
robust rules would need to reason about types and resource ownership (which entity has an `OwnerId`, which
parameters identify it) rather than about identifiers.

**Precision was flattering, too.** The custom rules flagged none of the 14 look-alikes. Running them on the *fixed*
app, however, revealed three bugs in the frozen rules:

- the race rule does not recognise a concurrency token configured fluently with `Property(...).IsConcurrencyToken()`
- the Semgrep login rule accepts `[EnableRateLimiting]` only on the class, not on the action
- the Semgrep IDOR mirror cannot see an ownership filter inside a service query

Correct code, in other words, can still trigger the custom rules. I recorded these as reviewed false positives
rather than fixing the frozen rules.

**Measurement is fragile.** Twice a tooling detail would have silently changed the conclusions. A reused MSBuild
server meant CodeQL traced no compilation and produced an empty database. Juliet's .NET Framework code, extracted
without a build, resolved zero `SqlCommand` calls, which made default CodeQL look blind to SQL injection (0% recall)
until a reference-assembly stub raised it to 35%. Both were caught only because I checked that the extracted
database actually contained the expected types. I now treat such sanity checks as part of the method.

## 5. From findings to assurance

Detection is only useful if it leads to safer code. I built `BankApi.Fixed`, a twin of the API in which each
`VULN-XX` marker is replaced by a `FIX-XX` explanation:

- ownership checks on accounts, cards and standing orders, and role requirements on staff-only controllers
- LINQ and parameters for SQL, with an enum allow-list for the dynamic sort column
- no shell for the PDF converter, and System.Text.Json instead of Newtonsoft's type-name handling
- PBKDF2 with 600,000 iterations, a 30-minute lockout and a login rate limit
- positive amounts and an optimistic concurrency token on balances
- file paths confined to the user's own folder
- masked card numbers in logs, with no tokens or passwords logged at all
- a JWT key that must come from the environment, and a fallback policy that requires authentication everywhere

Forty-four **defense tests** replay every original exploit against the fixed app and assert that it is blocked;
most also check that the legitimate use still works. Because each exploit test first proves that the attack works
against the vulnerable twin, the defense tests cannot pass vacuously. All 84 tests pass.

The rules then became a **CI gate**: GitHub Actions builds both apps, runs all tests, analyses the fixed app with the
custom and default rules, uploads SARIF to code scanning, and fails on any finding with security-severity ≥ 7.0 that
is not on a reviewed list. Each entry on that list carries a justification and the test that proves the code safe.
As a check of the gate itself, it fails on the vulnerable app with 52 open findings and passes on the fixed app.

Finally, an **assurance case** in Goal Structuring Notation argues the claim *"the API protects customer funds and
data"*. It breaks the claim into authentication, authorization, input handling, data protection and transfer
integrity, and maps each control to OWASP ASVS 4.0.3 and related PCI DSS v4.0.1 requirements with its evidence. It
states explicitly that it claims no compliance. It records the holdout result as a *defeater*: "no findings" is weak
evidence, so the argument rests mainly on the tests. It lists open risks, such as unencrypted card numbers in the
database, no MFA and no token revocation, instead of arguing them away.

## 6. Threats to validity

- **Author bias.** I wrote the application, the flaws, the rules and the holdout. The holdout measures generalisation
  beyond my own tuning, not independent ground truth.
- **Scale.** 25 flaws in one code base is a case study, not a benchmark. One more or one fewer detection moves recall
  by 4–14 percentage points.
- **Baselines as shipped.** Default rulesets were not tuned, which is a fair baseline for "what you get for free"
  but not an upper bound on what CodeQL or Semgrep can do.
- **Synthetic external data.** Juliet is synthetic, targets .NET Framework and needed an extraction aid.
- **Unverified deployment paths.** The CI workflow and the SQL Server Docker setup were validated with the same
  scripts locally, but not yet on GitHub Actions or Docker.

## 7. Conclusion and next steps

Custom, banking-aware rules **can** find the access-control and business-logic flaws that default rulesets miss
entirely. Four modest pieces of domain knowledge (who the caller is, what an owned resource reference is, what a
balance is, what an amount is) were enough to raise development recall from 6/18 to 17/18 without false positives on
look-alikes. Built the way I built them, though, they overfit: the holdout dropped to 1/7. In practice the custom
rules complement the defaults rather than replace them, and their findings are only as trustworthy as the tests
behind them.

The next steps follow directly from the failures:

- have someone else write holdout flaws, or mine real IDOR fixes from open-source .NET projects
- replace name heuristics with type-based resource ownership
- make the IDOR check path-sensitive, so that a check on a *different* id no longer hides a flaw
- fix the three rule bugs in a versioned rules v2, keeping the frozen v1 results for comparison

## What I learned

- Writing a rule is easy; knowing what it *does not* catch is the actual work. The freeze-and-holdout discipline
  turned a perfect score into an honest one.
- In security tooling, silent failure is the default: an empty database and an unresolved type both produce
  plausible-looking zeros.
- Assurance is about the strength of evidence, not its volume: a defense test backed by a working exploit says
  more than a clean scan.
