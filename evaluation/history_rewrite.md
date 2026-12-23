# History rewrite (2026-12-23, before first publication)

Before the repository was first pushed, its local history was rewritten once with `git filter-branch` to

1. replace the author and committer e-mail with the GitHub noreply address, and
2. remove local home-directory paths from committed SARIF files (`evaluation/sanitize_sarif.py`).

Commit order, messages, author dates and every other file are unchanged; the final tree is byte-identical.
The annotated tag `rules-frozen-v1` was recreated on the rewritten freeze commit with its original date and message.

**Why this matters for the evaluation:** `evaluation/rules_frozen.sha256` names the freeze commit by its *old* id
(`099f6dd…`). The file hashes in that manifest are unaffected and still verify (`sha256sum -c`, also run by
`evaluation/run_tools.py`). Use the table to translate old ids, e.g. in commit messages.

| Old id | New id | Subject |
|---|---|---|
| `bdbe6a2` | `85e9117` | phase1: intentionally vulnerable DemoBank API with exploit tests and ground truth |
| `e609ded` | `4d5b8a3` | chore: normalise line endings to LF |
| `fc389f1` | `6f735d3` | phase2: custom banking-aware CodeQL queries (14 rules) |
| `099f6dd` | `1b1cb28` | phase2: Semgrep mirrors of the custom rules (16 rules) |
| `790bc27` | `1de93c1` | eval: freeze custom rules before holdout (rules-frozen-v1) |
| `3a9d80e` | `57358ec` | phase2: holdout set VULN-19..25 written after rule freeze |
| `1247ddf` | `8f9c9d7` | phase3: pre-register scoring clarifications; raw default-tool SARIF |
| `8b8e596` | `5048f5d` | phase3: scoring pipeline, default vs custom results, charts |
| `890dab7` | `0a9ed19` | phase3: pre-register Juliet C# subset protocol |
| `324d686` | `c79d00e` | phase3: Juliet C# 1.3 subset (2,356 test cases, 11 CWEs) |
| `e3703c9` | `c908d35` | docs: mark Phase 3 complete in CLAUDE.md |
| `8be7ef8` | `12ef54f` | phase4: BankApi.Fixed with all 25 flaws fixed and 26 defense test classes |
| `0701665` | `455cc06` | phase4: security gate, assurance case, CI workflow |
| `7ce853b` | `3690de5` | phase5: README, STRIDE threat model, project write-up |
| `58fc9bb` | `4f8dc6e` | chore: strip local home-directory paths from committed SARIF |
| `0dae61f` | `fc952e6` | docs: MIT licence |
