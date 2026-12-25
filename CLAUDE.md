# CLAUDE.md — BankSecurityAnalyzer

> **The app in `src/BankApi` is intentionally vulnerable. Never deploy it, never expose its ports.**
> Everything is fictional ("DemoBank", `*.demobank.test`, test card PANs). No real bank code, data or branding.

## Research question
Can custom, banking-aware static analysis rules (CodeQL primary, Semgrep secondary) detect security flaws
in a .NET banking API that default CodeQL/Semgrep rulesets miss — especially access-control and business-logic flaws?

## Stack
.NET 10 (LTS) · ASP.NET Core Web API (controllers) · EF Core 10 · SQL Server 2022 (Docker) / SQLite (tests)
· xUnit + WebApplicationFactory · CodeQL (C#) · Semgrep · Python 3.12 for evaluation · GitHub Actions.

## Layout
| Path | Purpose |
|---|---|
| `src/BankApi` | Vulnerable API (Controllers → Services → Repositories → EF `BankDbContext`) |
| `src/BankApi.Fixed` | Fixed copy — same structure, namespace `BankApi.Fixed`, every `VULN-XX` replaced by a `FIX-XX` comment |
| `tests/BankApi.Tests` | `Exploits/` one class per VULN (attack succeeds); `SafePaths/` proves SAFE-xx are safe; `Defenses/` (Phase 4) attacks blocked on Fixed |
| `rules/codeql`, `rules/semgrep` | Custom rules (Phase 2) |
| `evaluation/` | `ground_truth.csv`, `cwe_families.json`, run/score scripts, SARIF, results |
| `assurance/`, `docs/` | Assurance case, threat model, write-up |

## Conventions
- **Markers:** every planted flaw has `// VULN-XX: <type> (CWE-NNN) - <detail>` on the line(s) directly above it;
  every look-alike has `// SAFE-XX: <why it is safe>`. JSON config uses the same `//` comments (ASP.NET Core allows them).
- `evaluation/ground_truth.csv` is the source of truth: `id,label,file,line,line_end,alt_locations,method,cwe,cwe_family,description,sast_detectable,detectability_note`.
  `line..line_end` is the vulnerable code (excluding the marker comment); `alt_locations` = `file:start-end;...` (e.g. shared sinks).
  One id may span several rows (VULN-11). **Re-check line numbers after editing any marked file** (`grep -rn "// VULN-\|// SAFE-" src`).
- Labels: `vuln` (development set), `safe` (look-alike, should NOT be flagged), `holdout` (added after rules are frozen — Phase 2 end).
- Pre-registered matching rule + scoring: see `evaluation/README.md` and `evaluation/cwe_families.json`. Do not change silently.
- No commas inside CSV fields (file is parsed without quoting).
- New code must stay realistic: layered, DI, async + `CancellationToken`, records for DTOs, no "toy" names.
  Do not introduce *unplanted* vulnerabilities (e.g. CSV export escapes formulas, HTML is encoded) — they would corrupt ground truth.
- Tests: one `IClassFixture<BankApiFactory>` (vulnerable) or `<FixedBankApiFactory>` (fixed, injects a random JWT key) per class ⇒ fresh SQLite DB per class. Seed users: alice / bob / admin (`DemoUsers`).
- Config is read lazily (options / DbContext factory lambda) so `WebApplicationFactory.UseSetting` overrides work.
- Commit after each milestone; messages `phaseN: <what>`.

## Commands
```bash
dotnet build BankSecurityAnalyzer.sln
dotnet test  BankSecurityAnalyzer.sln          # SQLite, no Docker needed
docker compose up --build                      # API on http://localhost:8080 (Swagger UI at /swagger), SQL Server on 1433
```
Seed logins: `alice@demobank.test / Alice#2024!`, `bob@demobank.test / Bob#2024!`, `admin@demobank.test / Admin#2024!`.

Evaluation (set CODEQL / DOTNET env vars to the paths below; uses `evaluation/.venv`):
```bash
evaluation/.venv/Scripts/python.exe evaluation/run_tools.py      # rebuild DB, run 4 configs, score -> evaluation/results/
evaluation/.venv/Scripts/python.exe evaluation/score.py          # rescore only
evaluation/.venv/Scripts/python.exe evaluation/juliet/run_juliet.py [--score-only]
```
CodeQL DB creation silently captures nothing if MSBuild/compiler servers or stale bin/obj are reused - `run_tools.py`
shuts servers down and deletes bin/obj + the DB first. Manual FP triage lives in `evaluation/triage.csv` (never changes scores).

EF migrations (SQL Server): `dotnet tool restore && dotnet ef migrations add <Name> --project src/BankApi --output-dir Data/Migrations`.

## Environment notes (dev machine)
- .NET 10 SDK 10.0.405 is installed per-user at `%LOCALAPPDATA%\Microsoft\dotnet10` (system-wide winget install hung on UAC).
  The `dotnet` on PATH is 9.x — call `"$LOCALAPPDATA/Microsoft/dotnet10/dotnet.exe"` directly.
- NuGet: .NET 11 packages exist — **pin every Microsoft.* package to 10.0.x** (currently 10.0.16). `Microsoft.Bcl.Cryptography`
  is pinned to 10.0.16 because the transitive 10.0.2 has GHSA-jhxf-6qff-p2jg (not a planted flaw).
- CodeQL CLI 2.27.7: `%LOCALAPPDATA%\codeql-home\codeql\codeql.exe` (codeql/csharp-all 7.4.4).
  Python 3.12: `%LOCALAPPDATA%\Programs\Python\Python312\python.exe`. Semgrep 1.190 in `evaluation/.venv`
  (needs `PYTHONUTF8=1` on Windows). Docker is **not** installed (compose file unverified).
- GitHub CLI 2.108.0 (portable, user folder): `%LOCALAPPDATA%\Programs\gh\bin\gh.exe`, logged in as salihahassan01 and set
  as git credential helper. Commits use the GitHub noreply address (repo-local `user.email`).
- CodeQL DB: `codeql database create evaluation/codeql-db/bankapi --language=csharp --source-root=src/BankApi
  --command="<dotnet10> build BankApi.csproj --no-incremental"`; custom suite `rules/codeql/suites/demobank.qls`.

## Progress
- [x] Plan approved (decisions: .NET 10, holdout set = yes, public GitHub repo, vuln list as proposed + VULN-18 token logging)
- [x] **Phase 1** — API (8 controllers), 18 planted vulns, 14 safe look-alikes, `ground_truth.csv`, 20 exploit tests +
      13 safe-path tests (33/33 green, stable over 4 runs), EF migration, Docker Compose (written; **not yet run — Docker missing**)
- [x] **Phase 2** — 14 CodeQL queries (`rules/codeql`, shared `DemoBank/Banking.qll`) + 16 Semgrep rules; frozen at
      tag `rules-frozen-v1` (`evaluation/rules_frozen.sha256`). **Never edit `rules/` again** (would invalidate holdout).
      Holdout VULN-19..25 added with 7 exploit tests (40/40 green). Preliminary: dev 17/18 (CodeQL) and 18/18 (Semgrep),
      holdout 1/7 each, 0 safe flagged. SARIF in `evaluation/sarif/custom-*-full.sarif`.
- [x] **Phase 3** — `evaluation/run_tools.py` + `score.py` (results in `evaluation/results/summary.md`, charts, triage),
      Juliet subset via `evaluation/juliet/run_juliet.py` (`results/juliet_summary.md`). Headline: custom rules find 13 of 25
      flaws no default ruleset finds (all 6 access-control/business-logic dev+holdout hits are custom-only); defaults find
      VULN-22/25 that custom misses; VULN-21/23/24 found by nothing. Holdout recall 1/7 per custom tool (overfitting).
      Juliet: custom CodeQL 22% vs default 24% recall; custom Semgrep 0% (ASP.NET-specific sources).
- [x] **Phase 4** — `src/BankApi.Fixed` (namespace `BankApi.Fixed`, `FIX-XX` comments, own migration; needs `Jwt__Key` +
      `ConnectionStrings__BankDb` from the environment), 44 defense tests (84/84 total), `evaluation/run_tools.py --target fixed`
      + `fixed_report.py` gate (PASS on fixed, FAIL with 52 open highs on vulnerable), `assurance/assurance_case.md`
      + `accepted_findings.csv` (11 reviewed FPs incl. 3 frozen-rule bugs), `.github/workflows/ci.yml` (**not yet run on GitHub**).
- [x] **Phase 5** — `README.md` (results, findings, limitations), `docs/threat_model.md` (DFD + STRIDE mapped to VULN/FIX/R ids),
      `docs/writeup.md` (~2,300 words). Keep their numbers in sync with `evaluation/results/*.md` if anything is rerun.
- [x] **Published** at https://github.com/salihahassan01/BankSecurityAnalyzer (public, MIT). CI green on run 51371334050:
      84/84 tests on Linux, gate PASS, SARIF in code scanning. History rewritten once before publication
      (noreply e-mail, local paths stripped): see `evaluation/history_rewrite.md`. **Never rewrite published history.**
- Open: run `docker compose up` once Docker is installed; bump actions off Node 20 (deprecation warning).

## Cut order if behind
Juliet → Docker/SQL Server (SQLite only) → CI failing on findings → Semgrep mirrors.
Never cut: vulnerable API, custom CodeQL rules, evaluation table, fixed version, README.
