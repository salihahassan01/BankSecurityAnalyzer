"""Juliet C# 1.3 subset: run default and custom rules, score per test case (protocol: evaluation/README.md).

    python evaluation/juliet/run_juliet.py               # download (if needed), extract, analyse, score
    python evaluation/juliet/run_juliet.py --score-only  # rescore existing SARIF

Environment: CODEQL, SEMGREP as for evaluation/run_tools.py.
Writes evaluation/sarif/juliet-*.sarif and evaluation/results/juliet_{summary.md,metrics.csv}.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVAL = HERE.parent
ROOT = EVAL.parent
sys.path.insert(0, str(EVAL))

from run_tools import (  # noqa: E402  (shared tool discovery and suite names)
    CUSTOM_CODEQL_SUITE,
    DEFAULT_CODEQL_SUITE,
    DEFAULT_SEMGREP_CONFIGS,
    tool,
    verify_frozen_rules,
)
from score import load_families, rule_cwes  # noqa: E402

URL = "https://samate.nist.gov/SARD/downloads/test-suites/2020-08-01-juliet-test-suite-for-csharp-v1-3.zip"
SHA256 = "2e6dbac4741fb020a0b1c2db69e98aed165987df2bd70bd51f7c8c5302c8e8f8"
ZIP = HERE / "download" / "juliet-csharp-1.3.zip"
SOURCE = HERE / "source"
SUBSET = HERE / "subset"
DB = HERE / "db"
SARIF = EVAL / "sarif"
RESULTS = EVAL / "results"

# Pre-registered subset (evaluation/README.md).
CWES = [89, 78, 23, 36, 259, 321, 327, 328, 532, 209, 613]

TOOL_FILES = {
    "codeql-default": "juliet-default-codeql.sarif",
    "codeql-custom": "juliet-custom-codeql.sarif",
    "semgrep-default": "juliet-default-semgrep.sarif",
    "semgrep-custom": "juliet-custom-semgrep.sarif",
}

CASE_RE = re.compile(r"^(CWE(\d+)_.+?_\d+)([a-z])?(?:_(bad|good\w*|base))?\.cs$")
METHOD_RE = re.compile(r"^\s*(?:public|private|protected|internal)\b[^=;]*?\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")


# --------------------------------------------------------------------------- preparation


def prepare() -> None:
    if not ZIP.exists():
        ZIP.parent.mkdir(parents=True, exist_ok=True)
        print("downloading", URL)
        urllib.request.urlretrieve(URL, ZIP)
    digest = hashlib.sha256(ZIP.read_bytes()).hexdigest()
    if digest != SHA256:
        sys.exit(f"unexpected Juliet archive hash {digest}")
    if not (SOURCE / "src" / "testcases").exists():
        with zipfile.ZipFile(ZIP) as archive:
            for member in archive.namelist():
                target = (SOURCE / member).resolve()
                if not str(target).startswith(str(SOURCE.resolve())):
                    sys.exit(f"refusing to extract {member}")  # the archive is untrusted input
            archive.extractall(SOURCE)

    shutil.rmtree(SUBSET, ignore_errors=True)
    testcases = SOURCE / "src" / "testcases"
    for cwe_dir in sorted(testcases.iterdir()):
        match = re.match(r"CWE(\d+)_", cwe_dir.name)
        if not match or int(match.group(1)) not in CWES:
            continue
        for file in cwe_dir.rglob("*.cs"):
            target = SUBSET / file.relative_to(testcases)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(file, target)
    # Extraction aid (README, Juliet section): the test cases target .NET Framework (System.Data.SqlClient,
    # System.Web). Without a project declaring that, build-mode=none resolves neither SqlCommand nor HttpRequest,
    # so SQL sinks and web sources silently vanish. The stub only tells the extractor which references to load;
    # nothing is built or run. TestCaseSupport.dll (Juliet's IO helpers) is referenced, never executed.
    lib = SUBSET / "lib"
    lib.mkdir(parents=True, exist_ok=True)
    for dll in (SOURCE / "lib").glob("*.dll"):
        shutil.copyfile(dll, lib / dll.name)
    references = "\n".join(
        f'    <Reference Include="{dll.stem}"><HintPath>lib\\{dll.name}</HintPath></Reference>' for dll in sorted(lib.glob("*.dll")))
    (SUBSET / "JulietExtraction.csproj").write_text(f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net48</TargetFramework>
    <OutputType>Library</OutputType>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.NETFramework.ReferenceAssemblies" Version="1.0.3" PrivateAssets="all" />
  </ItemGroup>
  <ItemGroup>
    <Reference Include="System.Web" />
    <Reference Include="System.Data" />
    <Reference Include="System.Configuration" />
{references}
  </ItemGroup>
</Project>
""", encoding="utf-8")
    print(sum(1 for _ in SUBSET.rglob("*.cs")), "files in subset")


def analyse() -> None:
    codeql, semgrep = tool("CODEQL", "codeql"), tool("SEMGREP", "semgrep")
    dotnet = tool("DOTNET", "dotnet")
    shutil.rmtree(DB, ignore_errors=True)
    # build-mode=none still calls `dotnet` (NuGet / reference assemblies); the repo's global.json pins SDK 10,
    # so the .NET 10 SDK must come first on PATH or dependency resolution silently degrades.
    sdk_env = {**os.environ, "PATH": str(Path(dotnet).parent) + os.pathsep + os.environ.get("PATH", "")}
    run([codeql, "database", "create", str(DB), "--language=csharp", "--build-mode=none",
         f"--source-root={SUBSET}", "--overwrite"], env=sdk_env)
    for suite, name in ((DEFAULT_CODEQL_SUITE, "codeql-default"), (str(CUSTOM_CODEQL_SUITE), "codeql-custom")):
        run([codeql, "database", "analyze", str(DB), suite, "--format=sarif-latest",
             f"--output={SARIF / TOOL_FILES[name]}", "--threads=0", "--ram=6000"])
    env = {**os.environ, "PYTHONUTF8": "1"}
    common = ["scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--sarif", "--timeout=30"]
    defaults = [arg for cfg in DEFAULT_SEMGREP_CONFIGS for arg in ("--config", cfg)]
    run([semgrep, *common, *defaults, "-o", str(SARIF / TOOL_FILES["semgrep-default"]), "."], env=env, cwd=SUBSET)
    run([semgrep, *common, "--config", str(ROOT / "rules" / "semgrep"), "-o", str(SARIF / TOOL_FILES["semgrep-custom"]), "."],
        env=env, cwd=SUBSET)
    from sanitize_sarif import sanitize

    for name in TOOL_FILES.values():
        sanitize(SARIF / name)


def run(cmd: list[str], cwd: Path = ROOT, **kwargs) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=cwd, **kwargs)


# --------------------------------------------------------------------------- scoring


def relative(uri: str) -> str | None:
    uri = uri.replace("\\", "/")
    idx = uri.find("CWE")
    return uri[idx:] if idx >= 0 else None


class FileIndex:
    """Maps (file, line) to the Juliet side (bad / good / None) of the enclosing method."""

    def __init__(self) -> None:
        self._methods: dict[str, list[tuple[int, str]]] = {}

    def side(self, rel: str, line: int) -> str | None:
        name = Path(rel).name
        match = CASE_RE.match(name)
        if not match:
            return None
        if rel not in self._methods:
            headers = []
            path = SUBSET / rel
            if path.exists():
                for no, text in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    m = METHOD_RE.match(text)
                    if m and " new " not in text:
                        headers.append((no, m.group(1)))
            self._methods[rel] = headers
        enclosing = None
        for no, method in self._methods[rel]:
            if no > line:
                break
            enclosing = method
        for label in (enclosing or "").lower(), (match.group(4) or ""):
            if label.startswith("bad"):
                return "bad"
            if label.startswith("good"):
                return "good"
        return None


def all_cases() -> dict[str, int]:
    cases = {}
    for file in SUBSET.rglob("*.cs"):
        m = CASE_RE.match(file.name)
        if m:
            cases[m.group(1)] = int(m.group(2))
    return cases


def score() -> None:
    families = load_families()
    family_of_cwe = {cwe: name for name, cwes in families.items() for cwe in cwes}
    cases = all_cases()
    index = FileIndex()
    by_family_total = defaultdict(int)
    for cwe in cases.values():
        by_family_total[family_of_cwe[cwe]] += 1

    metrics, table = [], []
    per_family: dict[str, dict[str, tuple[int, int]]] = defaultdict(dict)
    for name, file in TOOL_FILES.items():
        doc = json.loads((SARIF / file).read_text(encoding="utf-8"))
        bad_hits, good_hits = set(), set()
        for run_ in doc["runs"]:
            rules = {r["id"]: rule_cwes(r) for r in run_["tool"]["driver"].get("rules", [])}
            for ext in run_["tool"].get("extensions", []):
                for r in ext.get("rules", []):
                    rules.setdefault(r["id"], rule_cwes(r))
            for res in run_.get("results", []):
                loc = res.get("locations", [{}])[0].get("physicalLocation", {})
                rel = relative(loc.get("artifactLocation", {}).get("uri", ""))
                if not rel or "region" not in loc:
                    continue
                m = CASE_RE.match(Path(rel).name)
                if not m:
                    continue
                case, case_cwe = m.group(1), int(m.group(2))
                result_families = {family_of_cwe.get(c) for c in rules.get(res.get("ruleId"), set())}
                if family_of_cwe[case_cwe] not in result_families:
                    continue
                side = index.side(rel, loc["region"]["startLine"])
                if side == "bad":
                    bad_hits.add(case)
                elif side == "good":
                    good_hits.add(case)
        tp, fp, n = len(bad_hits), len(good_hits), len(cases)
        metrics.append([name, "all", n, tp, fp, f"{tp / n:.3f}", f"{fp / n:.3f}"])
        table.append(f"| {name} | {n} | {tp} | {tp / n:.1%} | {fp} | {fp / n:.1%} |")
        for fam, total in sorted(by_family_total.items()):
            fam_tp = sum(1 for c in bad_hits if family_of_cwe[cases[c]] == fam)
            fam_fp = sum(1 for c in good_hits if family_of_cwe[cases[c]] == fam)
            per_family[fam][name] = (fam_tp, fam_fp)
            metrics.append([name, fam, total, fam_tp, fam_fp, f"{fam_tp / total:.3f}", f"{fam_fp / total:.3f}"])

    with (RESULTS / "juliet_metrics.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(["tool", "family", "cases", "tp_cases", "fp_cases", "recall", "fp_rate"])
        writer.writerows(metrics)

    lines = ["# Juliet C# 1.3 subset", "", "Generated by `evaluation/juliet/run_juliet.py`. Protocol: `evaluation/README.md`.", "",
             f"CWEs: {', '.join(map(str, CWES))}. Test cases: {len(cases)}.", "",
             "| Configuration | Cases | TP cases (bad flagged) | Recall | FP cases (good flagged) | FP rate |",
             "|---|---|---|---|---|---|", *table, "",
             "## Recall / FP rate per class", "",
             "| Class | Cases | " + " | ".join(TOOL_FILES) + " |", "|---|---|" + "---|" * len(TOOL_FILES)]
    for fam, total in sorted(by_family_total.items()):
        cells = []
        for name in TOOL_FILES:
            fam_tp, fam_fp = per_family[fam][name]
            cells.append(f"{fam_tp / total:.0%} / {fam_fp / total:.0%}")
        lines.append(f"| {fam} | {total} | " + " | ".join(cells) + " |")
    lines += ["", "Cells: recall / FP rate (share of test cases whose good side was flagged).", ""]
    (RESULTS / "juliet_summary.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(lines))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--score-only", action="store_true")
    args = parser.parse_args()
    if not args.score_only:
        verify_frozen_rules()
        prepare()
        analyse()
    score()


if __name__ == "__main__":
    main()
