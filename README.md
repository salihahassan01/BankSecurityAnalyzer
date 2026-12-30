# BankSecurityAnalyzer

> ⚠️ **WARNING: INTENTIONALLY VULNERABLE SOFTWARE.**
> `src/BankApi` contains deliberately planted security flaws (SQL injection, command injection, IDOR, broken
> authorization, insecure deserialization and more) for security research and education.
> **Never deploy it, never expose it to a network you do not control, and never put real data in it.**
> "DemoBank" is fictional; all names, accounts and card numbers are test data. No real bank's code, data or branding is used.

Custom, banking-aware static-analysis rules for ASP.NET Core, measured against the default CodeQL and Semgrep rulesets
on a purpose-built vulnerable banking API, then used as a CI gate on a fixed version of the same API.

## The problem

Off-the-shelf SAST rulesets are good at *injection*: untrusted data flowing into a dangerous API. Banking APIs fail
in other ways too. A customer can move money out of *someone else's* account because the account id in the request
is never compared with the logged-in user. A negative amount silently reverses a transfer. Two parallel requests
spend the same balance twice. None of these involve a "dangerous API". The flaw is a **missing check**, and the code
looks perfectly normal.

**Research question:** *Can custom, banking-aware static analysis rules detect security flaws in a .NET banking API that
default CodeQL and Semgrep rulesets miss, especially access-control and business-logic flaws?*

## Approach

```mermaid
flowchart LR
    subgraph Build["1. Ground truth"]
        API["src/BankApi<br/>vulnerable API<br/>25 planted flaws<br/>14 safe look-alikes"]
        GT["ground_truth.csv<br/>file, lines, CWE"]
        EX["Exploit tests<br/>prove each flaw is real"]
    end
    subgraph Rules["2. Rules (frozen before holdout)"]
        CQ["14 custom CodeQL queries<br/>+ shared Banking.qll"]
        SG["16 custom Semgrep rules"]
        DEF["Default rulesets<br/>CodeQL security-extended<br/>Semgrep p/csharp + p/secrets"]
    end
    subgraph Eval["3. Evaluation"]
        RUN["run_tools.py → SARIF"]
        SC["score.py<br/>pre-registered matching"]
        RES["precision / recall / F1<br/>per tool, class, dev vs holdout<br/>+ Juliet C# subset"]
    end
    subgraph Fix["4. Assurance"]
        FIXED["src/BankApi.Fixed<br/>all 25 flaws fixed"]
        DT["Defense tests<br/>every attack blocked"]
        GATE["CI security gate<br/>+ assurance case"]
    end
    API --> GT --> SC
    API --> EX
    CQ & SG & DEF --> RUN --> SC --> RES
    API --> FIXED --> DT
    CQ & SG & DEF --> GATE
    FIXED --> GATE
```

1. **A realistic vulnerable API.** An ASP.NET Core 10 / EF Core banking API (12 controllers, about 2,500 lines of C#,
   layered controllers → services → repositories). It contains **18 development flaws** plus **14 safe look-alikes**,
   code that resembles a flaw but is correct, to measure false positives. Every flaw has an xUnit exploit test that
   proves it is exploitable.
2. **Custom rules.** 14 CodeQL queries built on a shared library (`rules/codeql/DemoBank/Banking.qll`) that encodes
   ASP.NET Core conventions (actions, model binding, claims) and banking vocabulary (accounts, balances, amounts,
   cards), plus 16 Semgrep mirrors. Each query is explained in plain words in [rules/codeql/README.md](rules/codeql/README.md).
3. **Freeze, then holdout.** The rules were frozen (git tag `rules-frozen-v1`, SHA-256 manifest). Afterwards **7 holdout
   flaws** were added in shapes the rules had never seen, each with an exploit test.
4. **Pre-registered scoring.** The matching rule (file + line window + CWE family) was written down before any tool
   ran ([evaluation/README.md](evaluation/README.md)). Clarifications were committed before the default-tool results
   were inspected.
5. **Fix and assure.** `src/BankApi.Fixed` fixes all 25 flaws. 44 defense tests replay every exploit against it. A CI
   gate fails on any unreviewed high-severity finding, and an [assurance case](assurance/assurance_case.md) organises
   the evidence.

## Results

25 planted flaws (18 development + 7 holdout). Full tables: [evaluation/results/summary.md](evaluation/results/summary.md).

| Configuration | Dev recall | Holdout recall | False positives | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| CodeQL default (security-extended) | 6/18 | 2/7 | 9 | 0.47 | 0.32 | 0.38 |
| **CodeQL custom** | **17/18** | 1/7 | 0 | 1.00 | 0.72 | 0.84 |
| Semgrep default (p/csharp + p/secrets) | 1/18 | 1/7 | 0 | 1.00 | 0.08 | 0.15 |
| **Semgrep custom** | **18/18** | 1/7 | 0 | 1.00 | 0.76 | 0.86 |
| All four combined | 18/18 | 4/7 | 9 | 0.71 | 0.88 | 0.79 |

![Recall per configuration](evaluation/results/recall_per_tool.png)

![Recall by vulnerability class](evaluation/results/heatmap_tool_vs_class.png)

**External check: Juliet C# 1.3 subset** (NIST SARD, 2,356 test cases, 11 CWEs). Details: [juliet_summary.md](evaluation/results/juliet_summary.md).

| Configuration | Recall | False-positive rate |
|---|---|---|
| CodeQL default | 24.4% | 0.6% |
| CodeQL custom | 22.3% | 0.6% |
| Semgrep default | 28.3% | 26.0% |
| Semgrep custom | 0.0% | 0.0% |

## Findings

1. **Yes, for the cases the rules were built for.** 13 of the 25 flaws were found by a custom rule and by no default
   ruleset. This includes *every* detected access-control and business-logic flaw: IDOR on transfers, account details,
   cards and standing orders; an admin controller without a role; login without throttling; negative amounts; and the
   balance race condition. The default rulesets found **0 of 6** access-control flaws and 0 of 4 business-logic flaws.
2. **But they generalise poorly.** Holdout recall was **1 of 7 for each custom tool** (dev recall: 94–100%). The rules
   lean on names and API shapes: a privileged controller not called "admin", an amount changed through `ExecuteUpdate`
   instead of `-=`, a password logged inside a request object. Three holdout flaws were found by nothing.
3. **Defaults and custom rules are complementary.** Default CodeQL found two holdout flaws the custom rules missed
   (ADO.NET SQL injection and Zip Slip), and on generic Juliet code the custom CodeQL rules roughly match the
   defaults (22% vs 24%). The custom Semgrep rules score 0% there, because they only match ASP.NET controller code.
4. **Precision on the vulnerable app was flattering.** The custom rules flagged none of the 14 look-alikes, but on the
   *fixed* app they produced false positives caused by **three bugs in the frozen rules**: a fluent concurrency token
   was not recognised, an action-level rate-limit attribute was not accepted, and an ownership check inside a service
   was not visible to an intraprocedural rule. These are recorded, not patched, so the evaluation stays honest.
5. **Measurement pitfalls matter.** Two tooling issues would have silently distorted the numbers: a reused MSBuild
   server produced an empty CodeQL database, and build-free extraction of Juliet resolved 0 `SqlCommand` calls. Both
   were caught by sanity checks and are documented.

## Run it

Requirements: .NET 10 SDK. For the analysis you also need CodeQL CLI 2.27+, Python 3.12 and Semgrep 1.190.
Docker is optional.

```bash
# Exploits succeed on the vulnerable API, defenses hold on the fixed API (SQLite, no Docker needed)
dotnet test BankSecurityAnalyzer.sln

# Vulnerable API with SQL Server (Swagger UI at http://localhost:8080/swagger; bound to localhost only)
docker compose up --build

# Research results: default vs custom rules on the vulnerable API (SARIF + tables + charts)
pip install semgrep==1.190.0 matplotlib
CODEQL=/path/to/codeql DOTNET=$(which dotnet) python evaluation/run_tools.py

# Security gate on the fixed API (exit code 1 on an unreviewed high-severity finding)
CODEQL=/path/to/codeql DOTNET=$(which dotnet) python evaluation/run_tools.py --target fixed

# Juliet C# subset (downloads ~69 MB from NIST SARD)
CODEQL=/path/to/codeql DOTNET=$(which dotnet) python evaluation/juliet/run_juliet.py
```

The fixed API needs `Jwt__Key` (at least 32 bytes) and `ConnectionStrings__BankDb` from the environment. It refuses to
start without them by design. Seed logins for both APIs: `alice@demobank.test / Alice#2024!`,
`bob@demobank.test / Bob#2024!`, `admin@demobank.test / Admin#2024!`.

## Repository layout

| Path | Contents |
|---|---|
| [src/BankApi](src/BankApi) | Vulnerable API. Every flaw is marked `// VULN-XX` and every look-alike `// SAFE-XX` |
| [src/BankApi.Fixed](src/BankApi.Fixed) | Fixed twin; each fix is marked `// FIX-XX` |
| [tests/BankApi.Tests](tests/BankApi.Tests) | `Exploits/` (attack succeeds), `SafePaths/`, `Defenses/` (attack blocked) |
| [rules/codeql](rules/codeql), [rules/semgrep](rules/semgrep) | Custom rules (frozen at `rules-frozen-v1`) |
| [evaluation](evaluation) | Ground truth, CWE families, runners, scoring, SARIF, results, triage |
| [assurance](assurance) | Assurance case (GSN), reviewed false positives for the CI gate |
| [docs](docs) | [Threat model](docs/threat_model.md) (STRIDE + DFD), [write-up](docs/writeup.md) |
| [.github/workflows/ci.yml](.github/workflows/ci.yml) | Build + tests, security gate with SARIF upload, manual evaluation job |

## Limitations

- **Small, single-author ground truth.** 25 flaws in one application. The same person wrote the flaws, the rules and
  the holdout, so the holdout measures generalisation beyond the cases the rules were tuned on. It is not independent
  ground truth.
- **Name-based heuristics.** Several rules depend on banking vocabulary (`accountId`, `Balance`, `Amount`) and
  ASP.NET conventions. A code base with other naming would see lower recall.
- **Coarse IDOR reasoning.** "An ownership check is reachable from the endpoint" can be satisfied by a check on a
  *different* id, which would hide a real IDOR.
- **Default rulesets were not tuned.** They were used as shipped, which is the fair baseline for "what you get for
  free". Tuned or commercial configurations may do better.
- **Juliet is synthetic** and targets .NET Framework. Build-free extraction needed a reference-assembly stub
  (documented in the protocol).
- **Tests run on SQLite only.** The Docker Compose setup (SQL Server 2022) was run manually: migrations, seeding, login
  and account queries work. The automated tests, locally and in CI, use SQLite, so SQL Server-specific behaviour (e.g. the
  raw SQL injection payloads) is only covered by that manual check.

## Future work

- Independent holdout flaws written by someone else, or real-world IDOR CVEs in open-source .NET projects.
- Rules v2: fix the three rule bugs, replace name heuristics with type- and data-flow-based resource ownership,
  model ADO.NET sinks and archive-entry sources.
- Track ownership per resource id instead of "any check reachable" (path-sensitive IDOR).
- Card-data encryption at rest, MFA and token revocation in the fixed API (residual risks R1–R4).

## Further reading

- [docs/writeup.md](docs/writeup.md): the project as a short paper
- [assurance/assurance_case.md](assurance/assurance_case.md): claims, evidence, residual risks (no compliance claim)
- [rules/codeql/README.md](rules/codeql/README.md): what each query does, in plain words

## Licence

[MIT](LICENSE). The vulnerable API exists for education and research only; the warning at the top applies to every use.
