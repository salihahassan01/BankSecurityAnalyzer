"""Score SARIF output of each static-analysis configuration against evaluation/ground_truth.csv.

Implements the pre-registered matching rule in evaluation/README.md:
  same file + (primary / code-flow / related location within [line-3, line_end+3] or an alt_location)
  + CWE in the row's family (evaluation/cwe_families.json).

Usage:  python evaluation/score.py            (from the repository root)
Writes: evaluation/results/{summary.md, metrics.csv, per_flaw.csv, unmatched_<tool>.csv,
                            recall_per_tool.png, heatmap_tool_vs_class.png}
"""

from __future__ import annotations

import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVAL = ROOT / "evaluation"
SARIF = EVAL / "sarif"
RESULTS = EVAL / "results"

# Single-tool configurations: name -> SARIF file (all produced by evaluation/run_tools.py).
TOOLS: dict[str, list[str]] = {
    "codeql-default": ["default-codeql.sarif"],
    "codeql-custom": ["custom-codeql-full.sarif"],
    "semgrep-default": ["default-semgrep.sarif"],
    "semgrep-custom": ["custom-semgrep-full.sarif"],
}
# Unions (pre-registered in README "Clarifications").
TOOLS["codeql-default+custom"] = TOOLS["codeql-default"] + TOOLS["codeql-custom"]
TOOLS["semgrep-default+custom"] = TOOLS["semgrep-default"] + TOOLS["semgrep-custom"]
TOOLS["all"] = sorted({f for files in TOOLS.values() for f in files})

SCORED_PREFIX = "src/BankApi/"
EXCLUDED_PARTS = ("/bin/", "/obj/", "/Data/Migrations/")
WINDOW = 3


# --------------------------------------------------------------------------- inputs


@dataclass(frozen=True)
class Row:
    id: str
    label: str  # vuln | safe | holdout
    family: str
    ranges: tuple[tuple[str, int, int], ...]


@dataclass
class Result:
    tool_file: str
    rule: str
    cwes: frozenset[int]
    message: str
    primary: tuple[str, int]
    locations: list[tuple[str, int]] = field(default_factory=list)


def load_families() -> dict[str, set[int]]:
    raw = json.loads((EVAL / "cwe_families.json").read_text(encoding="utf-8"))
    return {k: set(v) for k, v in raw.items() if not k.startswith("_")}


def load_ground_truth() -> list[Row]:
    rows = []
    with (EVAL / "ground_truth.csv").open(encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            ranges = [(r["file"], int(r["line"]) - WINDOW, int(r["line_end"]) + WINDOW)]
            for alt in filter(None, r["alt_locations"].split(";")):
                path, span = alt.rsplit(":", 1)
                start, end = (int(x) for x in span.split("-"))
                ranges.append((path, start, end))
            rows.append(Row(r["id"], r["label"], r["cwe_family"], tuple(ranges)))
    return rows


def normalise_uri(uri: str) -> str:
    uri = uri.replace("\\", "/")
    uri = re.sub(r"^file:/+", "", uri)
    idx = uri.find(SCORED_PREFIX)
    if idx >= 0:
        return uri[idx:]
    # CodeQL reports paths relative to its source root (src/BankApi).
    return SCORED_PREFIX + uri.lstrip("/")


CWE_RE = re.compile(r"(?i)\bcwe[-_ ]?0*(\d+)")


def rule_cwes(rule: dict) -> frozenset[int]:
    props = rule.get("properties", {})
    text = " ".join(str(t) for t in props.get("tags", []))
    text += " " + " ".join(str(c) for c in _as_list(props.get("cwe")))
    return frozenset(int(m) for m in CWE_RE.findall(text))


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def load_results(sarif_name: str) -> tuple[list[Result], dict]:
    doc = json.loads((SARIF / sarif_name).read_text(encoding="utf-8"))
    results: list[Result] = []
    meta = {"file": sarif_name, "tools": set()}
    for run in doc["runs"]:
        driver = run["tool"]["driver"]
        meta["tools"].add(f'{driver.get("name")} {driver.get("semanticVersion") or driver.get("version", "")}'.strip())
        rules = {r["id"]: rule_cwes(r) for r in driver.get("rules", [])}
        # Rules shipped in extensions (CodeQL query packs) carry their own metadata.
        for ext in run["tool"].get("extensions", []):
            for r in ext.get("rules", []):
                rules.setdefault(r["id"], rule_cwes(r))
        for res in run.get("results", []):
            locations = []

            def add(loc: dict) -> None:
                phys = loc.get("physicalLocation", {})
                if "region" in phys and "artifactLocation" in phys:
                    locations.append((normalise_uri(phys["artifactLocation"]["uri"]), phys["region"]["startLine"]))

            for loc in res.get("locations", []):
                add(loc)
            if not locations:
                continue
            primary = locations[0]
            for flow in res.get("codeFlows", []):
                for thread in flow.get("threadFlows", []):
                    for step in thread.get("locations", []):
                        add(step.get("location", {}))
            for loc in res.get("relatedLocations", []):
                add(loc)
            rule_id = res.get("ruleId") or res.get("rule", {}).get("id", "?")
            results.append(Result(sarif_name, rule_id, rules.get(rule_id, frozenset()),
                                  res.get("message", {}).get("text", "").replace("\n", " ")[:200],
                                  primary, locations))
    return results, meta


def in_scope(path: str) -> bool:
    return path.startswith(SCORED_PREFIX) and not any(part in "/" + path for part in EXCLUDED_PARTS)


# --------------------------------------------------------------------------- matching


def matching_rows(result: Result, rows: list[Row], families: dict[str, set[int]]) -> list[Row]:
    result_families = {name for name, cwes in families.items() if result.cwes & cwes}
    hits = []
    for row in rows:
        if row.family not in result_families:
            continue
        if any(f == p and lo <= line <= hi for f, line in result.locations for p, lo, hi in row.ranges):
            hits.append(row)
    return hits


@dataclass
class Score:
    detected: dict[str, set[str]]  # flaw id -> rules that found it
    fp_results: list[tuple[Result, str]]  # (result, reason)
    out_of_scope: int
    total_results: int


def score(results: list[Result], rows: list[Row], families: dict[str, set[int]]) -> Score:
    detected: dict[str, set[str]] = defaultdict(set)
    fps: list[tuple[Result, str]] = []
    out_of_scope = 0
    seen: set[tuple] = set()
    for res in results:
        if not in_scope(res.primary[0]):
            out_of_scope += 1
            continue
        # Identical results from overlapping SARIF files (unions) are counted once.
        key = (res.rule, res.primary, res.message)
        if key in seen:
            continue
        seen.add(key)
        hits = matching_rows(res, rows, families)
        flaws = [r for r in hits if r.label in ("vuln", "holdout")]
        if flaws:
            for r in flaws:
                detected[r.id].add(short_rule(res.rule))
        elif hits:
            fps.append((res, "safe:" + ",".join(sorted({r.id for r in hits}))))
        else:
            fps.append((res, "unmatched"))
    return Score(detected, fps, out_of_scope, len(seen) + out_of_scope)


def short_rule(rule: str) -> str:
    return rule.split("/")[-1].split(".")[-1]


def fp_family(res: Result, reason: str, rows_by_id: dict[str, Row], families: dict[str, set[int]]) -> str:
    if reason.startswith("safe:"):
        return rows_by_id[reason[5:].split(",")[0]].family
    fams = sorted(name for name, cwes in families.items() if res.cwes & cwes)
    return fams[0] if fams else "(no mapped CWE)"


def prf(tp: int, fn: int, fp: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


# --------------------------------------------------------------------------- reporting


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    RESULTS.mkdir(exist_ok=True)
    families = load_families()
    rows = load_ground_truth()
    rows_by_id = {r.id: r for r in rows}
    flaw_ids = {label: sorted({r.id for r in rows if r.label == label}) for label in ("vuln", "holdout")}
    all_flaws = flaw_ids["vuln"] + flaw_ids["holdout"]
    family_of = {r.id: r.family for r in rows}
    family_names = sorted({family_of[i] for i in all_flaws})

    cache: dict[str, tuple[list[Result], dict]] = {}
    scores: dict[str, Score] = {}
    versions: set[str] = set()
    for tool, files in TOOLS.items():
        results: list[Result] = []
        for f in files:
            if f not in cache:
                cache[f] = load_results(f)
                versions |= cache[f][1]["tools"]
            results += cache[f][0]
        scores[tool] = score(results, rows, families)

    # metrics.csv: overall, per set, per family
    metric_rows = []
    for tool, s in scores.items():
        fp = len(s.fp_results)
        for subset, ids in (("all", all_flaws), ("dev", flaw_ids["vuln"]), ("holdout", flaw_ids["holdout"])):
            tp = sum(1 for i in ids if i in s.detected)
            p, r, f1 = prf(tp, len(ids) - tp, fp)
            metric_rows.append([tool, subset, "all", tp, len(ids) - tp, fp, f"{p:.3f}", f"{r:.3f}", f"{f1:.3f}"])
        fp_by_family = defaultdict(int)
        for res, reason in s.fp_results:
            fp_by_family[fp_family(res, reason, rows_by_id, families)] += 1
        for fam in family_names:
            ids = [i for i in all_flaws if family_of[i] == fam]
            tp = sum(1 for i in ids if i in s.detected)
            p, r, f1 = prf(tp, len(ids) - tp, fp_by_family[fam])
            metric_rows.append([tool, "all", fam, tp, len(ids) - tp, fp_by_family[fam], f"{p:.3f}", f"{r:.3f}", f"{f1:.3f}"])
    write_csv(RESULTS / "metrics.csv", ["tool", "set", "family", "tp", "fn", "fp", "precision", "recall", "f1"], metric_rows)

    # per_flaw.csv
    single = [t for t in TOOLS if "+" not in t and t != "all"]
    per_flaw = []
    for i in all_flaws:
        per_flaw.append([i, rows_by_id[i].label, family_of[i]] +
                        [" ".join(sorted(scores[t].detected.get(i, []))) or "-" for t in single])
    write_csv(RESULTS / "per_flaw.csv", ["id", "set", "family"] + single, per_flaw)

    # unmatched_<tool>.csv for manual triage (single tools only; unions are subsets of these).
    # Triage outcomes come from evaluation/triage.csv; they are reported but never change the scores.
    triage = load_triage()
    triage_counts: dict[str, dict[str, int]] = {}
    for tool in single:
        out, counts = [], defaultdict(int)
        for r, reason in sorted(scores[tool].fp_results, key=lambda x: (x[0].primary, x[0].rule)):
            outcome, note = triage.get((tool, r.rule, r.primary[0], r.primary[1]), ("untriaged", ""))
            counts[outcome] += 1
            out.append([reason, r.rule, r.primary[0], r.primary[1], " ".join(map(str, sorted(r.cwes))),
                        r.message.replace(",", ";"), outcome, note])
        triage_counts[tool] = dict(counts)
        write_csv(RESULTS / f"unmatched_{tool}.csv",
                  ["reason", "rule", "file", "line", "cwes", "message", "triage", "note"], out)

    charts(scores, flaw_ids, family_names, family_of)
    summary(scores, flaw_ids, family_names, family_of, rows_by_id, single, sorted(versions), triage_counts)
    print((RESULTS / "summary.md").read_text(encoding="utf-8"))


def write_csv(path: Path, header: list[str], rows: list[list]) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def load_triage() -> dict[tuple[str, str, str, int], tuple[str, str]]:
    path = EVAL / "triage.csv"
    if not path.exists():
        return {}
    with path.open(encoding="utf-8", newline="") as fh:
        return {(r["tool"], r["rule"], r["file"], int(r["line"])): (r["outcome"], r["note"]) for r in csv.DictReader(fh)}


def summary(scores, flaw_ids, family_names, family_of, rows_by_id, single, versions, triage_counts) -> None:
    all_flaws = flaw_ids["vuln"] + flaw_ids["holdout"]
    n_dev, n_hold = len(flaw_ids["vuln"]), len(flaw_ids["holdout"])
    lines = ["# Evaluation results", "",
             "Generated by `evaluation/score.py` - do not edit by hand. Matching rule: `evaluation/README.md`.", "",
             "Tool versions: " + "; ".join(versions), "",
             "## Overall", "",
             f"| Configuration | Dev recall ({n_dev}) | Holdout recall ({n_hold}) | TP | FN | FP | Precision | Recall | F1 |",
             "|---|---|---|---|---|---|---|---|---|"]
    for tool, s in scores.items():
        dev = sum(1 for i in flaw_ids["vuln"] if i in s.detected)
        hold = sum(1 for i in flaw_ids["holdout"] if i in s.detected)
        tp = dev + hold
        fp = len(s.fp_results)
        p, r, f1 = prf(tp, len(all_flaws) - tp, fp)
        lines.append(f"| {tool} | {dev}/{n_dev} | {hold}/{n_hold} | {tp} | {len(all_flaws) - tp} | {fp} | {p:.2f} | {r:.2f} | {f1:.2f} |")
    lines += ["", "FP = results matching only a `safe` look-alike or no ground-truth row (see `unmatched_<tool>.csv`).",
              "Out-of-scope results (bin/obj/migrations) per configuration: " +
              ", ".join(f"{t} {s.out_of_scope}" for t, s in scores.items()) + ".", "",
              "Manual triage of FP results (`evaluation/triage.csv`; reported only, scores unchanged): " +
              "; ".join(f"{t}: " + (", ".join(f"{n} {o}" for o, n in sorted(c.items())) or "none")
                        for t, c in triage_counts.items()) + ".", "",
              "## Recall per vulnerability class (dev + holdout)", "",
              "| Class | n | " + " | ".join(single) + " |", "|---|---|" + "---|" * len(single)]
    for fam in family_names:
        ids = [i for i in all_flaws if family_of[i] == fam]
        cells = [f"{sum(1 for i in ids if i in scores[t].detected)}/{len(ids)}" for t in single]
        lines.append(f"| {fam} | {len(ids)} | " + " | ".join(cells) + " |")
    lines += ["", "## Per flaw", "", "| Id | Set | Class | " + " | ".join(single) + " |", "|---|---|---|" + "---|" * len(single)]
    for i in all_flaws:
        cells = ["✓" if i in scores[t].detected else "·" for t in single]
        lines.append(f"| {i} | {rows_by_id[i].label} | {family_of[i]} | " + " | ".join(cells) + " |")
    custom_only = [i for i in all_flaws
                   if (i in scores["codeql-custom"].detected or i in scores["semgrep-custom"].detected)
                   and i not in scores["codeql-default"].detected and i not in scores["semgrep-default"].detected]
    default_only = [i for i in all_flaws
                    if (i in scores["codeql-default"].detected or i in scores["semgrep-default"].detected)
                    and i not in scores["codeql-custom"].detected and i not in scores["semgrep-custom"].detected]
    nobody = [i for i in all_flaws if i not in scores["all"].detected]
    lines += ["", "## Answer to the research question (mechanical)", "",
              f"- Found by custom rules but by **no** default ruleset: {', '.join(custom_only) or 'none'}",
              f"- Found by a default ruleset but by **no** custom rule: {', '.join(default_only) or 'none'}",
              f"- Found by nothing: {', '.join(nobody) or 'none'}", "",
              "![Recall per tool](recall_per_tool.png)", "", "![Tool vs class](heatmap_tool_vs_class.png)", ""]
    (RESULTS / "summary.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")


def charts(scores, flaw_ids, family_names, family_of) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    tools = list(scores)
    dev = [sum(1 for i in flaw_ids["vuln"] if i in scores[t].detected) / len(flaw_ids["vuln"]) for t in tools]
    hold = [sum(1 for i in flaw_ids["holdout"] if i in scores[t].detected) / len(flaw_ids["holdout"]) for t in tools]

    ink, muted, grid = "#1f2328", "#59636e", "#d0d7de"
    dev_color, hold_color = "#2f6fb0", "#e08a2c"
    fig, ax = plt.subplots(figsize=(10, 4.8), dpi=150)
    x = range(len(tools))
    width = 0.38
    bars_dev = ax.bar([i - width / 2 for i in x], dev, width, label=f"Development set (n={len(flaw_ids['vuln'])})", color=dev_color)
    bars_hold = ax.bar([i + width / 2 for i in x], hold, width, label=f"Holdout set (n={len(flaw_ids['holdout'])})", color=hold_color)
    for bars in (bars_dev, bars_hold):
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.015, f"{b.get_height():.0%}",
                    ha="center", va="bottom", fontsize=8, color=ink)
    ax.set_xticks(list(x), [t.replace("+", "+\n") for t in tools], fontsize=8, color=ink)
    ax.set_ylim(0, 1.1)
    ax.set_ylabel("Recall (flaws detected)", color=muted)
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.set_title("Recall per static-analysis configuration", loc="left", color=ink, fontsize=12)
    ax.grid(axis="y", color=grid, linewidth=0.6)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.legend(frameon=False, fontsize=8, loc="upper left")
    fig.tight_layout()
    fig.savefig(RESULTS / "recall_per_tool.png")
    plt.close(fig)

    single = [t for t in tools if "+" not in t and t != "all"]
    all_flaws = flaw_ids["vuln"] + flaw_ids["holdout"]
    matrix, labels = [], []
    for fam in family_names:
        ids = [i for i in all_flaws if family_of[i] == fam]
        row, lab = [], []
        for t in single:
            found = sum(1 for i in ids if i in scores[t].detected)
            row.append(found / len(ids))
            lab.append(f"{found}/{len(ids)}")
        matrix.append(row)
        labels.append(lab)
    fig, ax = plt.subplots(figsize=(7.5, 0.42 * len(family_names) + 1.4), dpi=150)
    im = ax.imshow(matrix, cmap="Blues", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(single)), single, fontsize=8, color=ink)
    ax.set_yticks(range(len(family_names)), family_names, fontsize=8, color=ink)
    ax.xaxis.tick_top()
    for r, lab in enumerate(labels):
        for c, text in enumerate(lab):
            ax.text(c, r, text, ha="center", va="center", fontsize=8, color="white" if matrix[r][c] > 0.6 else ink)
    for side in ax.spines.values():
        side.set_visible(False)
    cbar = fig.colorbar(im, ax=ax, fraction=0.04, pad=0.02, format=matplotlib.ticker.PercentFormatter(1.0))
    cbar.ax.tick_params(labelsize=7, colors=muted)
    cbar.outline.set_visible(False)
    ax.set_title("Recall by vulnerability class (dev + holdout)", loc="left", color=ink, fontsize=11, pad=28)
    fig.tight_layout()
    fig.savefig(RESULTS / "heatmap_tool_vs_class.png")
    plt.close(fig)


if __name__ == "__main__":
    main()
