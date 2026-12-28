# History rewrites

The history was rewritten with `git filter-branch` twice. Commit order, messages (apart from the tidy below), author
dates and the code, rules, tests and results in every commit are unchanged. The annotated tag `rules-frozen-v1` was
recreated each time on the rewritten freeze commit with its original date and message.

1. **2026-12-23, before first publication:** author and committer e-mail replaced with the GitHub noreply address;
   local home-directory paths removed from committed SARIF files (`evaluation/sanitize_sarif.py`).
2. **2026-12-28:** commit messages tidied and a private working-notes file that was not part of the project removed
   from every commit (commits that only touched it were dropped). The repository had no forks at the time.

**Why this matters for the evaluation:** `evaluation/rules_frozen.sha256` names the freeze commit by its *original* id
(`099f6dd…`). The file hashes in that manifest are unaffected and still verify (`sha256sum -c`, also run by
`evaluation/run_tools.py`). Use the table to translate original ids, e.g. in commit messages.

| Original id | Current id | Subject |
|---|---|---|
| `bdbe6a2` | `5eb8aa9` | phase1: intentionally vulnerable DemoBank API with exploit tests and ground truth |
| `e609ded` | `c3307a3` | chore: normalise line endings to LF |
| `fc389f1` | `cbde316` | phase2: custom banking-aware CodeQL queries (14 rules) |
| `099f6dd` | `4a284d0` | phase2: Semgrep mirrors of the custom rules (16 rules) |
| `790bc27` | `7db4104` | eval: freeze custom rules before holdout (rules-frozen-v1) |
| `3a9d80e` | `6a2de3b` | phase2: holdout set VULN-19..25 written after rule freeze |
| `1247ddf` | `21b603c` | phase3: pre-register scoring clarifications; raw default-tool SARIF |
| `8b8e596` | `c0bea83` | phase3: scoring pipeline, default vs custom results, charts |
| `890dab7` | `1ca5c98` | phase3: pre-register Juliet C# subset protocol |
| `324d686` | `f6727ee` | phase3: Juliet C# 1.3 subset (2,356 test cases, 11 CWEs) |
| `8be7ef8` | `9cefefd` | phase4: BankApi.Fixed with all 25 flaws fixed and 26 defense test classes |
| `0701665` | `0cff16a` | phase4: security gate, assurance case, CI workflow |
| `7ce853b` | `ad35a33` | phase5: README, STRIDE threat model, project write-up |
| `58fc9bb` | `fab670b` | chore: strip local home-directory paths from committed SARIF |
| `0dae61f` | `793e146` | docs: MIT licence |
| - | `f8ea8c8` | docs: record the pre-publication history rewrite (old -> new commit ids) |
| - | `a66908a` | ci: create the git-ignored DB folder; never upload stale SARIF |
| - | `440dd06` | ci: move actions to Node 24 releases |
| - | `56f3bf6` | docs: CI has run on GitHub Actions; drop stale limitation |
| - | `c15768c` | docs: record the commit-message tidy (rewrite 2) in the history log |
