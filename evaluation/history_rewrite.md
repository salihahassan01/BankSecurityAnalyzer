# History rewrites

**Rewrite 1 (2026-12-23, before first publication).** Before the repository was first pushed, its local history was rewritten once with `git filter-branch` to

1. replace the author and committer e-mail with the GitHub noreply address, and
2. remove local home-directory paths from committed SARIF files (`evaluation/sanitize_sarif.py`).

Commit order, messages, author dates and every other file are unchanged; the final tree is byte-identical.
The annotated tag `rules-frozen-v1` was recreated on the rewritten freeze commit with its original date and message.

**Why this matters for the evaluation:** `evaluation/rules_frozen.sha256` names the freeze commit by its *old* id
(`099f6dd…`). The file hashes in that manifest are unaffected and still verify (`sha256sum -c`, also run by
`evaluation/run_tools.py`). Use the tables to translate old ids, e.g. in commit messages.

**Rewrite 2 (2026-12-28, after publication).** Commit messages were tidied: a trailing metadata line was removed
from every commit. Authors, dates, order and every tree are unchanged (checked per commit), and `rules-frozen-v1` was
recreated on the rewritten freeze commit with its original date and message. The repository had no forks at the time.
The first table covers commits up to rewrite 1; the second covers commits made between the two rewrites.

| Original id | After rewrite 1 | After rewrite 2 (current) | Subject |
|---|---|---|---|
| `bdbe6a2` | `85e9117` | `6eb594b` | phase1: intentionally vulnerable DemoBank API with exploit tests and ground truth |
| `e609ded` | `4d5b8a3` | `0b33795` | chore: normalise line endings to LF |
| `fc389f1` | `6f735d3` | `e59930f` | phase2: custom banking-aware CodeQL queries (14 rules) |
| `099f6dd` | `1b1cb28` | `01927ea` | phase2: Semgrep mirrors of the custom rules (16 rules) |
| `790bc27` | `1de93c1` | `0b1f61f` | eval: freeze custom rules before holdout (rules-frozen-v1) |
| `3a9d80e` | `57358ec` | `5056fb6` | phase2: holdout set VULN-19..25 written after rule freeze |
| `1247ddf` | `8f9c9d7` | `8db68ff` | phase3: pre-register scoring clarifications; raw default-tool SARIF |
| `8b8e596` | `5048f5d` | `0e04aef` | phase3: scoring pipeline, default vs custom results, charts |
| `890dab7` | `0a9ed19` | `3095c62` | phase3: pre-register Juliet C# subset protocol |
| `324d686` | `c79d00e` | `67b5e55` | phase3: Juliet C# 1.3 subset (2,356 test cases, 11 CWEs) |
| `8be7ef8` | `12ef54f` | `c9fbb35` | phase4: BankApi.Fixed with all 25 flaws fixed and 26 defense test classes |
| `0701665` | `455cc06` | `881d4a3` | phase4: security gate, assurance case, CI workflow |
| `7ce853b` | `3690de5` | `027fec4` | phase5: README, STRIDE threat model, project write-up |
| `58fc9bb` | `4f8dc6e` | `6bb0055` | chore: strip local home-directory paths from committed SARIF |
| `0dae61f` | `fc952e6` | `3e9dc3c` | docs: MIT licence |

| Before rewrite 2 | After rewrite 2 (current) | Subject |
|---|---|---|
| `5c61a5b` | `da4db90` | docs: record the pre-publication history rewrite (old -> new commit ids) |
| `dc7a654` | `03cbe37` | ci: create the git-ignored DB folder; never upload stale SARIF |
| `4a7b7bc` | `9c245f9` | ci: move actions to Node 24 releases |
| `fce7657` | `d31ace9` | docs: CI has run on GitHub Actions; drop stale limitation |
