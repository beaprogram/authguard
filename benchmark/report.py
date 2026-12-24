# /// script
# requires-python = ">=3.12"
# dependencies = ["pyyaml==6.0.5"]
# ///
"""Write every document whose numbers come from result files, so no number is typed by hand (decisions D20).

Usage (from the repo root):
    uv run benchmark/report.py            # write the outputs
    uv run benchmark/report.py --check    # fail if an output differs from what the results give

Inputs (all script output or reviewed triage):
  benchmark/results/score.json            make bench (D17, D18)
  benchmark/results/flaw-gate.json        make flaw-gate (D19)
  benchmark/results/main-findings.json    make main-scan (D20)
  benchmark/results/pipeline-time.json    ci/pipeline_time.py, from a finished GitHub run (optional: TBD)
  threat-model/threats.md                 threat-model/generate.py
  benchmark/ground-truth.yaml, benchmark/fp-triage.yaml, ci/accepted-findings.yaml
Outputs:
  README.md blocks "report-results", "report-flaws", "report-missed"
  docs/false-positives.md
  docs/writeup.md, rendered from docs/writeup.template.md ({{name}} placeholders; 800 to 1,200 words)
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "benchmark" / "results"
README = ROOT / "README.md"
FALSE_POSITIVES = ROOT / "docs" / "false-positives.md"
WRITEUP, TEMPLATE = ROOT / "docs" / "writeup.md", ROOT / "docs" / "writeup.template.md"
HEAD, AG, SG, ZAP = "AuthGuard, generated checks with proven access only", "AuthGuard", "Semgrep p/default", "ZAP baseline + API"
TOOLS = [HEAD, AG, SG, ZAP]
SETS = {"vulnerable": "Original set", "holdout": "Holdout set"}
CATEGORY = {"second-location": "Real flaw, second location", "cwe-mismatch": "Real signal, unrelated CWE",
            "real-low": "Real, low risk, not planted", "false-positive": "False positive"}


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def duration(seconds: float | None) -> str:
    if seconds is None:
        return "TBD"
    m, s = divmod(int(round(seconds)), 60)
    return f"{m} min {s:02d} s" if m else f"{s} s"


def of(n: int, total: int) -> str:
    return f"{n} of {total}"


class Data:
    def __init__(self) -> None:
        self.score = load(RESULTS / "score.json")
        self.gate = load(RESULTS / "flaw-gate.json")
        self.main = load(RESULTS / "main-findings.json")
        self.pipeline = load(RESULTS / "pipeline-time.json")
        missing = [n for n, v in (("score.json", self.score), ("flaw-gate.json", self.gate), ("main-findings.json", self.main)) if v is None]
        if missing:
            raise SystemExit(f"missing results: {', '.join(missing)}")
        self.truth = yaml.safe_load((ROOT / "benchmark/ground-truth.yaml").read_text(encoding="utf-8"))["flaws"]
        self.triage = yaml.safe_load((ROOT / "benchmark/fp-triage.yaml").read_text(encoding="utf-8"))["entries"]
        self.accepted = yaml.safe_load((ROOT / "ci/accepted-findings.yaml").read_text(encoding="utf-8"))["accepted"]
        self.rows = {s: {r["tool"]: r for r in self.score["sets"][s]["strict"]["rows"]} for s in SETS}
        self.sens = {s: {r["tool"]: r for r in self.score["sets"][s]["sensitivity"]["rows"]} for s in SETS}
        self.planted = {s: self.score["sets"][s]["flaws"] for s in SETS}
        self.ids = {s: [f["id"] for f in self.truth if bool(f.get("holdout")) == (s == "holdout")] for s in SETS}

    def caught(self, s: str, tool: str) -> list[str]:
        return self.rows[s][tool]["caught"]

    def union(self, s: str) -> list[str]:
        return sorted({i for t in (HEAD, SG, ZAP) for i in self.caught(s, t)})

    def triaged(self) -> list[dict]:
        """Every strict false positive of the four tool rows, with its triage entry. Fails on gaps."""
        out, used, problems = [], set(), []
        for s in SETS:
            for tool in (AG, SG, ZAP):
                for label in self.rows[s][tool]["false_positive_findings"]:
                    hits = [i for i, e in enumerate(self.triage) if e["tool"] == tool and re.search(e["match"], label)]
                    if len(hits) != 1:
                        problems.append(f"{SETS[s]} {tool}: {label!r} matches {len(hits)} triage entries (need exactly 1)")
                        continue
                    used.add(hits[0])
                    out.append({"set": s, "tool": tool, "label": label, **self.triage[hits[0]]})
        problems += [f"triage entry matches nothing: {e['tool']} {e['match']}" for i, e in enumerate(self.triage) if i not in used]
        if problems:
            raise SystemExit("benchmark/fp-triage.yaml:\n  " + "\n  ".join(problems))
        return out

    def threat_coverage(self) -> str:
        text = (ROOT / "threat-model/threats.md").read_text(encoding="utf-8")
        m = re.search(r"\| Threats with at least one verifying automated test \| (\d+ of \d+ \([\d.]+%\)) \|", text)
        return m.group(1) if m else "TBD"

    def metrics(self) -> dict[str, str]:
        """Every number the documents quote, by name ({{name}} in the write-up template)."""
        m: dict[str, str] = {}
        V, H = "vulnerable", "holdout"
        for key, tool in (("ag", HEAD), ("agall", AG), ("sg", SG), ("zap", ZAP)):
            for s, tag in ((V, "v"), (H, "h")):
                m[f"{key}_{tag}"] = str(len(self.caught(s, tool)))
                m[f"{key}_fp_{tag}"] = str(self.rows[s][tool]["false_positives"])
                m[f"{key}_ac_{tag}"] = str(len(self.rows[s][tool]["caught_access_control"]))
            m[f"{key}_all"] = str(len(self.caught(V, tool)) + len(self.caught(H, tool)))
            m[f"{key}_sens_fp_v"] = str(self.sens[V][tool]["false_positives"])
        m.update(planted_v=str(self.planted[V]), planted_h=str(self.planted[H]), planted_all=str(self.planted[V] + self.planted[H]),
                 ac_v=str(self.score["sets"][V]["access_control_flaws"]), ac_h=str(self.score["sets"][H]["access_control_flaws"]),
                 combined_v=str(len(self.union(V))), combined_h=str(len(self.union(H))),
                 only_ag_v=str(len(self.rows[V][HEAD]["only_authguard"])), only_ag_h=str(len(self.rows[H][HEAD]["only_authguard"])))
        flaws = self.gate["flaws"]
        m.update(gate_blocked=str(sum(f["verdict"] == "blocked" for f in flaws)), gate_total=str(len(flaws)),
                 gate_own=str(sum(bool(f["blocked_by_own_diff"]) for f in flaws)),
                 gate_beyond=str(sum(bool(f["blocked_without_own_exploit_test"]) for f in flaws)),
                 gate_only_exploit=", ".join(f["id"] for f in flaws if not f["blocked_without_own_exploit_test"]) or "none",
                 gate_control=self.gate["control"]["verdict"])
        m["pipeline_time"] = duration(self.pipeline.get("pipeline_seconds_to_gate")) if self.pipeline else "TBD"
        m["threat_coverage"] = self.threat_coverage()
        t = self.main["totals"]
        m.update(main_high_before=str(t["high_before_triage"]), main_open=str(t["open"]),
                 main_accepted_fp=str(t["accepted_false_positive"]), main_accepted_risk=str(t["accepted_risk"]))
        tri = self.triaged()
        ag_fp = [x for x in tri if x["tool"] == AG]
        for cat in CATEGORY:
            m[f"ag_fp_{cat.replace('-', '_')}"] = str(sum(x["category"] == cat for x in ag_fp))
        m["ag_fp_total"] = str(len(ag_fp))
        missed_all = [i for s in SETS for i in self.ids[s] if i not in self.union(s)]
        ag_missed = [i for s in SETS for i in self.ids[s] if i not in self.caught(s, HEAD)]
        access = {f["id"] for f in self.truth if f["category"] == "access-control"}
        m["missed_all"] = ", ".join(missed_all) or "none"
        m["missed_all_n"] = str(len(missed_all))
        m["ag_missed"] = ", ".join(ag_missed) or "none"
        m["ag_missed_n"] = str(len(ag_missed))
        m["ag_missed_ac"] = ", ".join(i for i in ag_missed if i in access) or "none"
        m["ag_missed_other"] = ", ".join(i for i in ag_missed if i not in access) or "none"
        return m


# ------------------------------------------------------------------ README blocks

def block(name: str, body: list[str]) -> tuple[str, str, str]:
    begin = f"<!-- report-{name}:begin (generated by benchmark/report.py; do not edit) -->"
    return begin, f"<!-- report-{name}:end -->", "\n".join([begin, "", *body, "", f"<!-- report-{name}:end -->"])


def results_block(d: Data, m: dict[str, str]) -> list[str]:
    V, H = "vulnerable", "holdout"
    lines = ["| Measure | Original set | Holdout set |", "|---|---|---|"]
    for label, key in (("Caught by AuthGuard (headline: generated checks count only with proven access)", "ag"),
                       ("Caught by AuthGuard, every part counted", "agall"), ("Caught by Semgrep p/default", "sg"),
                       ("Caught by ZAP baseline + API", "zap")):
        lines.append(f"| {label} | {of(int(m[key + '_v']), d.planted[V])} | {of(int(m[key + '_h']), d.planted[H])} |")
    lines += [f"| Caught by at least one of AuthGuard (headline), Semgrep and ZAP | {of(int(m['combined_v']), d.planted[V])} | {of(int(m['combined_h']), d.planted[H])} |",
              f"| Caught only by AuthGuard | {m['only_ag_v']} | {m['only_ag_h']} |",
              f"| Access-control flaws caught: AuthGuard / Semgrep / ZAP | {m['ag_ac_v']} / {m['sg_ac_v']} / {m['zap_ac_v']} of {m['ac_v']} | {m['ag_ac_h']} / {m['sg_ac_h']} / {m['zap_ac_h']} of {m['ac_h']} |",
              f"| False positives, strict rule: AuthGuard (headline) / Semgrep / ZAP | {m['ag_fp_v']} / {m['sg_fp_v']} / {m['zap_fp_v']} | {m['ag_fp_h']} / {m['sg_fp_h']} / {m['zap_fp_h']} |",
              "", "No tool was tuned to the benchmark: AuthGuard is frozen (decisions D15), the other tools run with their public defaults. "
              f"Of AuthGuard's {m['ag_fp_total']} strict false positives (every part, both sets), {m['ag_fp_second_location']} are planted flaws reported at a second place "
              f"their patch touches and {m['ag_fp_cwe_mismatch']} are signals of a planted flaw with an unrelated CWE: [docs/false-positives.md](docs/false-positives.md).",
              "", "| Pipeline and main | Result |", "|---|---|",
              f"| Planted flaws sent as pull requests and blocked by the merge gate | {of(int(m['gate_blocked']), int(m['gate_total']))} |",
              f"| ... blocked by something other than the flaw's own exploit test | {of(int(m['gate_beyond']), int(m['gate_total']))} |",
              f"| Pull request without a flaw (control) | {m['gate_control']} |",
              f"| Pipeline time on GitHub, run start to gate decision | {m['pipeline_time']} |",
              f"| Threat-model threats with a verifying automated test | {m['threat_coverage']} |",
              f"| High or Critical findings on main: before triage / open after triage | {m['main_high_before']} / {m['main_open']} |",
              "", "Sources: [score](benchmark/results/score.md), [flaw gate](benchmark/results/flaw-gate.md), "
              "[main findings](benchmark/results/main-findings.md), [pipeline time](benchmark/results/pipeline-time.md), "
              "[threat model](threat-model/threats.md)."]
    return lines


def flaws_block(d: Data) -> list[str]:
    gate = {f["id"]: f for f in d.gate["flaws"]}
    lines = ["| Flaw | Set | What is wrong | CWE | AuthGuard | Semgrep | ZAP | Gate: blocked by |", "|---|---|---|---|---|---|---|---|"]
    for s in SETS:
        for f in (x for x in d.truth if x["id"] in d.ids[s]):
            marks = ["yes" if f["id"] in d.caught(s, t) else "-" for t in (HEAD, SG, ZAP)]
            g = gate.get(f["id"])
            blocked = ", ".join(g["blocked_by_own_diff"]) if g else "TBD"
            lines.append(f"| {f['id']} | {SETS[s].split()[0].lower()} | {f['title']} | {', '.join(f['cwe'])} | {' | '.join(marks)} | {blocked} |")
    lines += ["", "AuthGuard: headline (strict rule, generated checks only with proven access). Gate: suites whose findings, new against the "
              "pull request's base, block it. Details per flaw: [benchmark/results/score.md](benchmark/results/score.md), "
              "[benchmark/results/flaw-gate.md](benchmark/results/flaw-gate.md)."]
    return lines


def missed_block(d: Data, m: dict[str, str]) -> list[str]:
    title = {f["id"]: f["title"] for f in d.truth}
    ag = [i for s in SETS for i in d.ids[s] if i not in d.caught(s, HEAD)]
    lines = ["Missed by AuthGuard (headline, strict rule):", ""] + [f"- {i}: {title[i]}" for i in ag]
    lines += ["", f"Missed by all three tools: {m['missed_all']}.",
              f"In the merge gate, blocked only by the flaw's own exploit test: {m['gate_only_exploit']}."]
    return lines


# ------------------------------------------------------------------ docs

def false_positives(d: Data, m: dict[str, str]) -> str:
    tri = d.triaged()
    lines = ["# False positives", "", "<!-- Generated by benchmark/report.py from benchmark/results/ and the triage files. Do not edit by hand. -->", "",
             "Two kinds of findings are listed: the benchmark's false positives (strict scoring rule, decisions D17) and the "
             "findings on `main` that the merge gate accepts after review (decisions D20). Triage is kept in "
             "[`benchmark/fp-triage.yaml`](../benchmark/fp-triage.yaml) and [`ci/accepted-findings.yaml`](../ci/accepted-findings.yaml).", "",
             "Not every benchmark \"false positive\" is safe to ignore. The strict rule counts a finding only at the flaw's "
             "ground-truth location with a related CWE, so a real flaw reported one method away counts as a false positive. "
             "The AuthGuard rows count every part of AuthGuard (ArchUnit, its Semgrep rules and all generated checks); the "
             "README headline counts generated checks only with proven access, so its AuthGuard numbers are lower. "
             "Categories:", ""]
    lines += [f"- **{CATEGORY[c]}** (`{c}`)" for c in CATEGORY]
    lines += ["", "## Summary", "", "| Set | Tool | False positives | " + " | ".join(CATEGORY.values()) + " |",
              "|---|---|---|" + "---|" * len(CATEGORY)]
    for s in SETS:
        for tool in (AG, SG, ZAP):
            mine = [x for x in tri if x["set"] == s and x["tool"] == tool]
            lines.append(f"| {SETS[s]} | {tool} | {len(mine)} | " + " | ".join(str(sum(x["category"] == c for x in mine)) for c in CATEGORY) + " |")
    for s in SETS:
        lines += ["", f"## Benchmark: {SETS[s].lower()}", "", "| Tool | Finding | Category | Flaw | Safe to ignore | Why |", "|---|---|---|---|---|---|"]
        for x in (x for x in tri if x["set"] == s):
            lines.append(f"| {x['tool']} | `{x['label']}` | {CATEGORY[x['category']]} | {', '.join(x['flaws']) or '-'} | "
                         f"{'yes' if x['safe_to_ignore'] else 'no'} | {x['reason']} |")
    lines += ["", "## Findings on main accepted by the merge gate", "",
              f"A full scan of `main` ([main-findings.md](../benchmark/results/main-findings.md)) found {m['main_high_before']} High or Critical findings before triage; "
              f"{m['main_accepted_fp']} are false positives and {m['main_accepted_risk']} an accepted risk, so {m['main_open']} are open. "
              "Accepted findings stay in every report; they only stop blocking.", "",
              "| Tool | Finding | Kind | Why | Reviewed |", "|---|---|---|---|---|"]
    titles = {f["fingerprint"]: f["title"] for s in d.main["suites"].values() for f in s["accepted"]}
    for e in d.accepted:
        lines.append(f"| {e['suite']} | {titles.get(e['fingerprint'], '(not seen in the last main scan)')} | {e['kind']} | {e['reason']} | {e['reviewed']} |")
    return "\n".join(lines) + "\n"


def writeup(m: dict[str, str]) -> str:
    template = TEMPLATE.read_text(encoding="utf-8")
    unknown = sorted(set(re.findall(r"\{\{(\w+)\}\}", template)) - set(m))
    if unknown:
        raise SystemExit(f"docs/writeup.template.md uses unknown placeholders: {unknown}")
    text = re.sub(r"\{\{(\w+)\}\}", lambda x: m[x.group(1)], template)
    text = re.sub(r"\A<!--.*?-->\n", "<!-- Generated by benchmark/report.py from docs/writeup.template.md and benchmark/results/. Edit the template. -->\n",
                  text, count=1, flags=re.S)
    prose = "\n".join(l for l in text.splitlines() if not l.startswith(("|", "<!--", "#")))
    words = len(re.findall(r"[A-Za-z0-9][\w'/.-]*", prose))
    if not 800 <= words <= 1200:
        raise SystemExit(f"docs/writeup.md has {words} words; the brief asks for 800 to 1,200")
    return text


def replace_blocks(text: str, blocks: list[tuple[str, str, str]]) -> str:
    for begin, end, body in blocks:
        if begin not in text or end not in text:
            raise SystemExit(f"README.md has no {begin} ... {end} block")
        text = text[:text.index(begin)] + body + text[text.index(end) + len(end):]
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    d = Data()
    m = d.metrics()
    outputs = {README: replace_blocks(README.read_text(encoding="utf-8"),
                                      [block("results", results_block(d, m)), block("flaws", flaws_block(d)), block("missed", missed_block(d, m))]),
               FALSE_POSITIVES: false_positives(d, m), WRITEUP: writeup(m)}
    stale = [p for p, text in outputs.items() if not p.is_file() or p.read_text(encoding="utf-8") != text]
    if args.check:
        if stale:
            for p in stale:
                old = p.read_text(encoding="utf-8").splitlines() if p.is_file() else []
                rel = str(p.relative_to(ROOT))
                sys.stderr.writelines(line + "\n" for line in difflib.unified_diff(old, outputs[p].splitlines(), rel, rel + " (from results)", lineterm=""))
            print("report: STALE " + ", ".join(str(p.relative_to(ROOT)) for p in stale) + " (run: uv run benchmark/report.py)", file=sys.stderr)
            return 1
        print("report: OK (README blocks, docs/false-positives.md, docs/writeup.md match the results)")
        return 0
    for p, text in outputs.items():
        p.write_text(text, encoding="utf-8")
    print("report: wrote " + ", ".join(str(p.relative_to(ROOT)) for p in outputs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
