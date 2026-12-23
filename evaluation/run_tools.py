"""Run every static-analysis configuration and write SARIF to evaluation/sarif/.

    python evaluation/run_tools.py            # all four configurations, then score
    python evaluation/run_tools.py --skip-db  # reuse the existing CodeQL database
    python evaluation/run_tools.py --target fixed   # analyse src/BankApi.Fixed -> results/fixed_summary.md

Tool locations come from environment variables (defaults match the dev machine in CLAUDE.md):
    CODEQL   path to codeql(.exe)                     default: codeql on PATH
    DOTNET   path to a .NET 10 dotnet(.exe)           default: dotnet on PATH
    SEMGREP  path to semgrep(.exe)                    default: evaluation/.venv semgrep, else PATH
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVAL = ROOT / "evaluation"
SARIF = EVAL / "sarif"
DB = EVAL / "codeql-db" / "bankapi"

DEFAULT_CODEQL_SUITE = "codeql/csharp-queries:codeql-suites/csharp-security-extended.qls"
CUSTOM_CODEQL_SUITE = ROOT / "rules" / "codeql" / "suites" / "demobank.qls"
DEFAULT_SEMGREP_CONFIGS = ["p/csharp", "p/secrets"]
SEMGREP_EXCLUDES = ["Migrations", "bin", "obj"]


def tool(env: str, fallback: str) -> str:
    value = os.environ.get(env)
    if value:
        return value
    if env == "SEMGREP":
        venv = EVAL / ".venv" / ("Scripts/semgrep.exe" if os.name == "nt" else "bin/semgrep")
        if venv.exists():
            return str(venv)
    found = shutil.which(fallback)
    if not found:
        sys.exit(f"{fallback} not found - set {env}")
    return found


def run(cmd: list[str], **kwargs) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=ROOT, **kwargs)


def verify_frozen_rules() -> None:
    """Refuse to run if rules/ differs from the hashes recorded at the freeze."""
    manifest = EVAL / "rules_frozen.sha256"
    bad = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        digest, name = line.split(maxsplit=1)
        path = ROOT / name.lstrip("*")
        if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            bad.append(name)
    if bad:
        sys.exit(f"rules/ changed since the freeze: {bad}")
    print("rules/ matches rules_frozen.sha256")


TARGETS = {
    # name: (project folder, project file, CodeQL DB, SARIF names, post-processing script)
    "vulnerable": ("BankApi", "BankApi.csproj", DB,
                   {"codeql-default": "default-codeql.sarif", "codeql-custom": "custom-codeql-full.sarif",
                    "semgrep-default": "default-semgrep.sarif", "semgrep-custom": "custom-semgrep-full.sarif"},
                   "score.py"),
    "fixed": ("BankApi.Fixed", "BankApi.Fixed.csproj", EVAL / "codeql-db" / "bankapi-fixed",
              {"codeql-default": "fixed-default-codeql.sarif", "codeql-custom": "fixed-custom-codeql.sarif",
               "semgrep-default": "fixed-default-semgrep.sarif", "semgrep-custom": "fixed-custom-semgrep.sarif"},
              "fixed_report.py"),
}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-db", action="store_true", help="reuse the existing CodeQL database")
    parser.add_argument("--target", choices=TARGETS, default="vulnerable", help="which API to analyse")
    args = parser.parse_args()
    folder, project, db, outputs, post = TARGETS[args.target]
    source = ROOT / "src" / folder

    verify_frozen_rules()
    codeql, dotnet, semgrep = tool("CODEQL", "codeql"), tool("DOTNET", "dotnet"), tool("SEMGREP", "semgrep")
    SARIF.mkdir(parents=True, exist_ok=True)
    db.parent.mkdir(parents=True, exist_ok=True)  # git-ignored, so absent on a fresh checkout (e.g. CI)
    # Never leave a previous run's SARIF in place: if this run fails, nothing stale can be scored or uploaded.
    for name in outputs.values():
        (SARIF / name).unlink(missing_ok=True)

    if not args.skip_db:
        # CodeQL must observe every csc invocation: stop long-lived compiler/MSBuild servers and remove
        # bin/obj, otherwise MSBuild may skip compilation and the database ends up empty.
        subprocess.run([dotnet, "build-server", "shutdown"], cwd=ROOT, capture_output=True)
        for path in (source / "bin", source / "obj", db):
            shutil.rmtree(path, ignore_errors=True)
        # Source root = repository root, so SARIF paths are repo-relative (required by GitHub code scanning);
        # only files compiled by the traced build end up in the database.
        run([codeql, "database", "create", str(db), "--language=csharp", "--source-root=.", "--overwrite",
             f'--command="{dotnet}" build src/{folder}/{project} --no-incremental -nodeReuse:false -p:UseSharedCompilation=false'])

    for suite, key in ((DEFAULT_CODEQL_SUITE, "codeql-default"), (str(CUSTOM_CODEQL_SUITE), "codeql-custom")):
        run([codeql, "database", "analyze", str(db), suite, "--format=sarif-latest",
             f"--output={SARIF / outputs[key]}", "--threads=0", "--ram=6000"])

    env = {**os.environ, "PYTHONUTF8": "1"}
    excludes = [arg for ex in SEMGREP_EXCLUDES for arg in ("--exclude", ex)]
    common = ["scan", "--metrics=off", "--disable-version-check", *excludes, "--sarif"]
    defaults = [arg for cfg in DEFAULT_SEMGREP_CONFIGS for arg in ("--config", cfg)]
    run([semgrep, *common, *defaults, "-o", str(SARIF / outputs["semgrep-default"]), f"src/{folder}"], env=env)
    run([semgrep, *common, "--config", "rules/semgrep", "-o", str(SARIF / outputs["semgrep-custom"]), f"src/{folder}"], env=env)

    from sanitize_sarif import sanitize  # local paths reveal the user name; results are repo-relative

    for name in outputs.values():
        sanitize(SARIF / name)

    versions = {
        "codeql": subprocess.run([codeql, "version", "--format=terse"], capture_output=True, text=True).stdout.strip(),
        "semgrep": subprocess.run([semgrep, "--version"], capture_output=True, text=True, env=env).stdout.strip(),
        "codeql_default_suite": DEFAULT_CODEQL_SUITE,
        "semgrep_default_configs": DEFAULT_SEMGREP_CONFIGS,
    }
    (SARIF / "tool_versions.json").write_text(json.dumps(versions, indent=2) + "\n", encoding="utf-8")

    run([sys.executable, str(EVAL / post)])


if __name__ == "__main__":
    main()
