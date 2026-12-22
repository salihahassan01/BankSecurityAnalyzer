# Threat model: DemoBank API

> Fictional bank, educational code. The model covers both twins: `src/BankApi` (where the threats are planted and
> succeed) and `src/BankApi.Fixed` (where each one is mitigated). Ids `VULN-XX` / `FIX-XX` refer to the markers in the
> code and to `evaluation/ground_truth.csv`; residual risks `R1`–`R9` are defined in `assurance/assurance_case.md`.

Method: data-flow diagram (DFD), then STRIDE per element that crosses a trust boundary. Threats are rated by
**impact on a bank** (funds, card data, credentials, regulatory exposure), not by exploit difficulty.

## 1. System and assets

DemoBank is an ASP.NET Core 10 REST API (12 controllers) used by customers (web or mobile client) and by bank staff
(administrators and the support desk). It stores data in SQL Server through EF Core, keeps customer documents on
the file system, shells out to an HTML-to-PDF converter for statements and writes application logs.

| Asset | Why it matters |
|---|---|
| A1 Account balances and transactions | Direct financial loss; integrity of the ledger |
| A2 Customer credentials and bearer tokens | Account takeover |
| A3 JWT signing key | Forging any identity, including administrators |
| A4 Card data (PAN) | PCI DSS scope; fraud |
| A5 Personal data (names, e-mails, documents) | Privacy (GDPR) and phishing |
| A6 Database and third-party credentials | Full data compromise |
| A7 Server integrity (file system, processes) | Remote code execution |
| A8 Availability of login and payments | Customers cannot access their money |

## 2. Data-flow diagram

```mermaid
flowchart LR
    subgraph Internet["Untrusted: Internet"]
        Cust["Customer<br/>(web / mobile client)"]
        Staff["Bank staff<br/>(admin, support desk)"]
    end

    subgraph App["Trust boundary: API host"]
        API["DemoBank API<br/>ASP.NET Core<br/>controllers → services → repositories"]
        PDF["PDF converter<br/>(child process)"]
        Logs[("Application logs")]
        Files[("Document storage<br/>storage/documents/{userId}")]
    end

    subgraph Data["Trust boundary: data tier"]
        DB[("SQL Server<br/>users, accounts, cards,<br/>transactions, standing orders")]
    end

    Secrets[["Secret store / environment<br/>Jwt__Key, ConnectionStrings__BankDb"]]

    Cust -- "HTTPS: login, accounts, transfers,<br/>payments, documents, imports" --> API
    Staff -- "HTTPS: admin, support lookup" --> API
    API -- "JWT, JSON, files" --> Cust
    API -- "EF Core / ADO.NET (SQL)" --> DB
    API -- "process start + arguments" --> PDF
    API -- "read / write files" --> Files
    API -- "structured log events" --> Logs
    Secrets -. "configuration at start-up" .-> API
```

Trust boundaries: **TB1** Internet → API (all request data is untrusted, including uploaded archives and JSON
imports); **TB2** API → database; **TB3** API → operating system (files, processes); **TB4** API → logs (read by
operators and log tooling, often with wider access than the database); **TB5** secret store → API.

## 3. STRIDE analysis

### Spoofing

| Threat | Element / boundary | Asset | Vulnerable twin | Mitigation in fixed twin |
|---|---|---|---|---|
| Forge a token for any user with a signing key taken from the public source code | TB5 / API | A2, A3 | VULN-07 | FIX-07: key only from the environment, ≥ 256 bits, host refuses to start without it |
| Replay a stolen or old token indefinitely | TB1 | A2 | VULN-08 | FIX-08: lifetime validated, 1 h tokens, 30 s skew (R3: no revocation) |
| Guess passwords online | TB1 / `POST /api/auth/login` | A2 | VULN-12 | FIX-12: per-address rate limit + per-account 30 min lockout (R7: lockout abuse) |
| Crack passwords after a database leak | TB2 / DB | A2 | VULN-10 | FIX-10: salted PBKDF2-SHA256, 600,000 iterations |
| Enumerate valid e-mails via login timing | TB1 | A5 | (minor, not planted) | Fixed twin performs the same hashing work for unknown accounts |

### Tampering

| Threat | Element / boundary | Asset | Vulnerable twin | Mitigation in fixed twin |
|---|---|---|---|---|
| Debit someone else's account | TB1 / transfers | A1 | VULN-04 | FIX-04: debited account must belong to the caller |
| Reverse a transfer with a negative amount | TB1 / transfers | A1 | VULN-13 | FIX-13: `[Range]` + service guard |
| Create money with a negative outgoing payment | TB1 / payments | A1 | VULN-23 (holdout) | FIX-23 |
| Spend the same balance twice with parallel requests | API / DB | A1 | VULN-14 | FIX-14: optimistic concurrency token, 409 on conflict |
| Modify data through SQL injection | TB2 | A1, A5 | VULN-01, 02, 22 | FIX-01, 02 (parameters / LINQ), FIX-22 (sort column allow-list) |
| Cancel another customer's standing order; block their card | TB1 | A1, A8 | VULN-19, 20 (holdout) | FIX-19, 20: ownership enforced |
| Plant files in another customer's folder (Zip Slip) | TB3 / Files | A5, A7 | VULN-25 (holdout) | FIX-25: resolved path confined to the uploader's folder |
| Freeze all accounts as a customer | TB1 / admin | A1, A8 | VULN-06 + VULN-02 | FIX-06 (role), FIX-02 |

### Repudiation

| Threat | Element | Vulnerable twin | Fixed twin |
|---|---|---|---|
| A customer denies a transfer; staff deny an admin action | Logs | Events are logged with user ids, but logs are ordinary application logs | Same, plus log forging still reported (R6); no tamper-evident audit trail (R5) |

### Information disclosure

| Threat | Element / boundary | Asset | Vulnerable twin | Mitigation in fixed twin |
|---|---|---|---|---|
| Read another customer's account (IDOR) | TB1 / accounts | A1, A5 | VULN-05 | FIX-05 |
| Look up any customer's profile and balances | TB1 / support desk | A1, A5 | VULN-21 (holdout) | FIX-21: staff role required |
| Download other users' documents or server files | TB3 / Files | A5, A6 | VULN-16 | FIX-16 |
| Read other customers' transactions via SQL injection | TB2 | A1, A5 | VULN-01, 22 | FIX-01, 22 |
| Full card numbers, tokens, passwords in logs | TB4 | A2, A4 | VULN-15, 18, 24 | FIX-15 (masked PAN), FIX-18, FIX-24 (not logged) |
| Stack traces and database errors in responses | TB1 | A6, A7 | VULN-17 | FIX-17: generic problem document + trace id |
| Credentials committed in configuration | Repository | A6 | VULN-11 | FIX-11: values injected from the environment |
| Card numbers readable in a database dump | TB2 | A4 | (not planted) | **Open: R1** |

### Denial of service

| Threat | Element | Mitigation |
|---|---|---|
| Brute-force traffic on login | TB1 | Per-address login rate limit (FIX-12) |
| Lock a victim out on purpose | TB1 | Accepted trade-off (R7) |
| Zip bomb / huge upload | TB3 | Request size limit, ≤ 50 entries, ≤ 5 MB per entry (both twins) |
| Long-running PDF conversion | TB3 / PDF | Converter timeout (both twins) |

### Elevation of privilege

| Threat | Element / boundary | Asset | Vulnerable twin | Mitigation in fixed twin |
|---|---|---|---|---|
| Customer calls admin endpoints | TB1 / admin | A1, A5 | VULN-06 | FIX-06; fallback policy requires authentication for all endpoints by default |
| Run OS commands through the statement title | TB3 / PDF | A7 | VULN-03 | FIX-03: no shell, discrete arguments |
| Instantiate arbitrary .NET types from a JSON import | TB1 / imports | A7 | VULN-09 | FIX-09: System.Text.Json without type-name handling |
| Become any user by forging a token | TB5 | A3 | VULN-07 | FIX-07 |

## 4. Threats out of scope

- Network-level attacks (TLS configuration, DDoS at volume): assumed to be handled by the gateway (assumption A0.1).
- Supply-chain attacks on NuGet packages: dependencies are pinned. `Microsoft.Bcl.Cryptography` was raised to 10.0.16
  because of GHSA-jhxf-6qff-p2jg, but no software-composition analysis runs in CI.
- The client applications, the clearing-house integration (configuration only) and the PDF converter itself.
- Insider threats from database administrators (would need encryption at rest and key separation: R1).

## 5. How the model was used

Every planted flaw in the study corresponds to a STRIDE row above, and every row with a fix has a defense test
(`tests/BankApi.Tests/Defenses`). Threats marked *Open* are carried into the assurance case as residual risks
instead of being argued away.
