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
| `src/BankApi.Fixed` | Fixed copy (Phase 4) — same structure, vulnerabilities removed |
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
- Tests: one `IClassFixture<BankApiFactory>` per class ⇒ fresh SQLite DB per class. Seed users: alice / bob / admin (`DemoUsers`).
- Config is read lazily (options / DbContext factory lambda) so `WebApplicationFactory.UseSetting` overrides work.
- Commit after each milestone; messages `phaseN: <what>`.

## Commands
```bash
dotnet build BankSecurityAnalyzer.sln
dotnet test  BankSecurityAnalyzer.sln          # SQLite, no Docker needed
docker compose up --build                      # API on http://localhost:8080 (Swagger UI at /swagger), SQL Server on 1433
```
Seed logins: `alice@demobank.test / Alice#2024!`, `bob@demobank.test / Bob#2024!`, `admin@demobank.test / Admin#2024!`.

EF migrations (SQL Server): `dotnet tool restore && dotnet ef migrations add <Name> --project src/BankApi --output-dir Data/Migrations`.

## Environment notes (dev machine)
- .NET 10 SDK 10.0.405 is installed per-user at `%LOCALAPPDATA%\Microsoft\dotnet10` (system-wide winget install hung on UAC).
  The `dotnet` on PATH is 9.x — call `"$LOCALAPPDATA/Microsoft/dotnet10/dotnet.exe"` directly.
- NuGet: .NET 11 packages exist — **pin every Microsoft.* package to 10.0.x** (currently 10.0.16). `Microsoft.Bcl.Cryptography`
  is pinned to 10.0.16 because the transitive 10.0.2 has GHSA-jhxf-6qff-p2jg (not a planted flaw).
- Docker, CodeQL CLI, Semgrep, real Python not yet installed (needed for Docker check / Phase 2 / Phase 3).
  Semgrep: run via WSL/Docker locally; native in CI.

## Progress
- [x] Plan approved (decisions: .NET 10, holdout set = yes, public GitHub repo, vuln list as proposed + VULN-18 token logging)
- [x] **Phase 1** — API (8 controllers), 18 planted vulns, 14 safe look-alikes, `ground_truth.csv`, 20 exploit tests +
      13 safe-path tests (33/33 green, stable over 4 runs), EF migration, Docker Compose (written; **not yet run — Docker missing**)
- [ ] Phase 2 — custom CodeQL queries + Semgrep mirrors; then freeze rules and add holdout variants
- [ ] Phase 3 — evaluation (default vs custom, dev vs holdout, Juliet subset)
- [ ] Phase 4 — Fixed app, Defense tests, assurance case, CI
- [ ] Phase 5 — README, threat model, write-up

## Cut order if behind
Juliet → Docker/SQL Server (SQLite only) → CI failing on findings → Semgrep mirrors.
Never cut: vulnerable API, custom CodeQL rules, evaluation table, fixed version, README.
