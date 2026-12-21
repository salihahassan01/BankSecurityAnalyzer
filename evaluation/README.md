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
