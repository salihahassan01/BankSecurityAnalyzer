# evaluation/

| File | Purpose |
|---|---|
| `ground_truth.csv` | Every planted flaw (`vuln`), look-alike (`safe`) and later `holdout` variant, with exact line ranges. |
| `cwe_families.json` | Pre-registered CWE equivalence classes used for matching. |

## Pre-registered matching rule (fixed before any tool is run)
A SARIF result **matches** a ground-truth row when **all** hold:
1. same file (repo-relative path);
2. the result's primary location **or any location in its code flow / related locations** lies within
   `[line - 3, line_end + 3]` of the row, or within an `alt_locations` range (`file:start-end`, `;`-separated);
3. the result's CWE (from rule tags) is in the row's `cwe_family`.

Scoring per tool:
- **TP** – a `vuln`/`holdout` flaw id matched by ≥1 result (several results on one flaw count once; an id with several rows counts once).
- **FN** – a `vuln`/`holdout` id with no matching result.
- **FP** – a result matching a `safe` row, **or** a result matching no row at all. Unmatched results are also written
  to `results/unmatched_<tool>.csv` for manual triage; triage outcomes are reported, never silently re-labelled.
- Precision, recall and F1 are reported overall, per CWE family, and separately for the development (`vuln`) and `holdout` sets.

### Clarifications (recorded before default-tool results were inspected, Phase 3)
- **Scope.** Only results in `src/BankApi/**` excluding generated/build output (`bin/`, `obj/`, `Data/Migrations/`)
  are scored, for every tool alike. Out-of-scope results are counted separately and not scored.
- **Overlap tie-break.** A result that matches a `vuln`/`holdout` row is a true-positive result even if one of its
  code-flow steps also falls inside a `safe` row (shared sinks, e.g. `Process.Start` for VULN-03 / SAFE-07).
  It is an FP only if it matches *only* `safe` rows, or no row.
- **Precision units.** TP counts flaw ids, FP counts results (as above), so `precision = TP / (TP + FP)`.
  For the dev / holdout split, recall is per set; FPs cannot be attributed to a set, so per-set precision uses the
  tool's total FP count (conservative).
- **Unions.** `codeql-default+custom`, `semgrep-default+custom` and `all` are the union of the corresponding SARIF
  files, scored with the same rule.

Rules of thumb for honesty: default rulesets are fixed in advance (CodeQL `csharp-security-extended.qls`,
Semgrep `p/csharp` + `p/secrets`); tool versions are recorded with every run.

## Holdout set (written after the rules were frozen)
- Rules frozen at tag `rules-frozen-v1`; `rules_frozen.sha256` proves `rules/` was not edited afterwards
  (`sha256sum -c evaluation/rules_frozen.sha256`).
- VULN-19 … VULN-25 (`label = holdout`) are new flaws in classes the rules target, written in shapes the rules
  were not developed against: non-account resources (standing orders, cards), a privileged controller not named
  "admin", ADO.NET `DbCommand.CommandText`, a balance change via `ExecuteUpdate`, a secret logged inside a record,
  and Zip Slip. Each has an exploit test in `tests/BankApi.Tests/Exploits` (`[Trait("Set", "holdout")]`).
- **Threat to validity:** the same author wrote the rules and the holdout variants. The holdout measures
  generalisation beyond the cases the rules were tuned on, not independent ground truth.
- No new `safe` look-alikes were added with the holdout, so holdout *precision* reuses the existing `safe` rows
  plus any result on holdout code that matches no row.

## Juliet C# 1.3 subset (external sanity check; protocol recorded before any tool was run on it)
- Source: NIST SARD "Juliet Test Suite for C# v1.3" (`2020-08-01-juliet-test-suite-for-csharp-v1-3.zip`,
  sha256 `2e6dbac4741fb020a0b1c2db69e98aed165987df2bd70bd51f7c8c5302c8e8f8`). Not committed; `evaluation/juliet/run_juliet.py`
  downloads, extracts and scores it.
- **Subset:** every test case of the CWEs that map onto this study's classes: 89 (sql-injection), 78 (command-injection),
  23, 36 (path-traversal), 259, 321 (hardcoded-secret), 327, 328 (weak-crypto), 532 (sensitive-logging),
  209 (error-exposure), 613 (token-validation).
- **Extraction:** CodeQL `--build-mode=none` (Juliet targets .NET Framework/System.Web and is not built), same suites
  as above; Semgrep on the same `.cs` files.
- **Extraction fix (applied after the first run, before results were used):** with plain `build-mode=none` CodeQL
  resolved 0 `SqlCommand` and 0 `HttpRequest` calls (Juliet targets .NET Framework), so SQL sinks and web sources
  did not exist in the database. `run_juliet.py` therefore adds a stub `JulietExtraction.csproj` (net48 reference
  assemblies + Juliet's `lib/*.dll`) to the subset; afterwards 15,160 `SqlCommand` and 1,536 `HttpRequest` calls resolve.
  The test cases are unchanged and nothing is built or executed. Semgrep is unaffected (syntactic).
- **Scoring (standard Juliet practice):** a *test case* is a file, or the a/b/c/... files of one multi-file variant.
  A result is attributed to the nearest enclosing method; `Bad*` methods (or `*_bad.cs` files) are the flawed side,
  `Good*` methods (or `*_good*.cs` files) the fixed side; other helpers are ignored. Only the primary location counts.
  A result counts only if its CWE is in the family of the test case's CWE.
  - TP case: ≥1 result on the bad side. FP case: ≥1 result on the good side.
  - Recall = TP cases / cases; FP rate = FP cases / cases.
- **Expectation stated in advance:** the custom rules model ASP.NET Core sources (actions, DTOs) and banking names,
  while Juliet's sources are console/environment/files/sockets/databases. Low custom-rule recall on Juliet is
  expected and is reported rather than tuned away (`rules/` stays frozen).
