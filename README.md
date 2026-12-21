# BankSecurityAnalyzer

> ⚠️ **WARNING — INTENTIONALLY VULNERABLE SOFTWARE.**
> `src/BankApi` contains deliberately planted security flaws (SQL injection, command injection, IDOR, broken
> authorization, insecure deserialization, …) for security research and education.
> **Never deploy it, never expose it to a network you do not control, and never put real data in it.**
> "DemoBank" is fictional; all names, accounts and card numbers are test data.

Custom, banking-aware static analysis rules for ASP.NET Core, evaluated against default CodeQL and Semgrep rulesets.

**Research question:** *Can custom, banking-aware static analysis rules detect security flaws in a .NET banking API
that default CodeQL and Semgrep rulesets miss, especially access-control and business-logic flaws?*

_Full README (approach, architecture, results, limitations) arrives in Phase 5. See `CLAUDE.md` for current status._

## Quick start
```bash
dotnet test                    # exploit proofs, no Docker needed
docker compose up --build      # API on http://localhost:8080/swagger
```
