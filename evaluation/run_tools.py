"""Run every static-analysis configuration and write SARIF to evaluation/sarif/.

    python evaluation/run_tools.py            # all four configurations, then score
    python evaluation/run_tools.py --skip-db  # reuse the existing CodeQL database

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


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-db", action="store_true", help="reuse the existing CodeQL database")
    args = parser.parse_args()

    verify_frozen_rules()
    codeql, dotnet, semgrep = tool("CODEQL", "codeql"), tool("DOTNET", "dotnet"), tool("SEMGREP", "semgrep")
    SARIF.mkdir(parents=True, exist_ok=True)

    if not args.skip_db:
        # CodeQL must observe every csc invocation: stop long-lived compiler/MSBuild servers and remove
        # bin/obj, otherwise MSBuild may skip compilation and the database ends up empty.
        subprocess.run([dotnet, "build-server", "shutdown"], cwd=ROOT, capture_output=True)
        for folder in (ROOT / "src" / "BankApi" / "bin", ROOT / "src" / "BankApi" / "obj", DB):
            shutil.rmtree(folder, ignore_errors=True)
        run([codeql, "database", "create", str(DB), "--language=csharp", "--source-root=src/BankApi", "--overwrite",
             f'--command="{dotnet}" build BankApi.csproj --no-incremental -nodeReuse:false -p:UseSharedCompilation=false'])

    for suite, out in ((DEFAULT_CODEQL_SUITE, "default-codeql.sarif"), (str(CUSTOM_CODEQL_SUITE), "custom-codeql-full.sarif")):
        run([codeql, "database", "analyze", str(DB), suite, "--format=sarif-latest",
             f"--output={SARIF / out}", "--threads=0", "--ram=6000"])

    env = {**os.environ, "PYTHONUTF8": "1"}
    excludes = [arg for ex in SEMGREP_EXCLUDES for arg in ("--exclude", ex)]
    common = ["scan", "--metrics=off", "--disable-version-check", *excludes, "--sarif"]
    defaults = [arg for cfg in DEFAULT_SEMGREP_CONFIGS for arg in ("--config", cfg)]
    run([semgrep, *common, *defaults, "-o", str(SARIF / "default-semgrep.sarif"), "src/BankApi"], env=env)
    run([semgrep, *common, "--config", "rules/semgrep", "-o", str(SARIF / "custom-semgrep-full.sarif"), "src/BankApi"], env=env)

    versions = {
        "codeql": subprocess.run([codeql, "version", "--format=terse"], capture_output=True, text=True).stdout.strip(),
        "semgrep": subprocess.run([semgrep, "--version"], capture_output=True, text=True, env=env).stdout.strip(),
        "codeql_default_suite": DEFAULT_CODEQL_SUITE,
        "semgrep_default_configs": DEFAULT_SEMGREP_CONFIGS,
    }
    (SARIF / "tool_versions.json").write_text(json.dumps(versions, indent=2) + "\n", encoding="utf-8")

    run([sys.executable, str(EVAL / "score.py")])


if __name__ == "__main__":
    main()
