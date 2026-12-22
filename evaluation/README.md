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
