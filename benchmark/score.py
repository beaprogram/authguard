# /// script
# requires-python = ">=3.12"
# dependencies = ["pyyaml==6.0.5"]
# ///
"""Score every tool against the ground truth with the rule in decisions D17.

Usage (from the repo root; normally through `make bench`):
    uv run benchmark/score.py

Reads benchmark/results/raw/<branch>/ (written by run_tools.py) for `vulnerable` (original set,
VULN-NN) and `holdout` (holdout set, H-NN), and writes benchmark/results/score.md and .json.
Every number comes from those raw files and benchmark/ground-truth.yaml.

Matching (D17): a finding matches a flaw if it is in the same class and member, or on the same
endpoint (HTTP method and path template). Flaws with no class, member or endpoint match by file.
Each flaw counts once per tool; a finding that matches no flaw of the set is a false positive.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import yaml
from javasrc import enclosing
from worktrees import ROOT

RESULTS = ROOT / "benchmark" / "results"
RAW = RESULTS / "raw"
GROUND_TRUTH = ROOT / "benchmark" / "ground-truth.yaml"
APP_JAVA = "app/src/main/java/"
ENDPOINT_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE) (/\S*)$")
SETS = {"vulnerable": ("Original set (VULN-NN)", False), "holdout": ("Holdout set (H-NN)", True)}
TOOLS = ["AuthGuard", "Semgrep p/default", "ZAP baseline + API"]
PARTS = ["ArchUnit rules", "AuthGuard Semgrep rules", "Generated authorization checks"]


def template_key(path: str) -> str:
    return re.sub(r"\{[^}/]+\}", "{}", path.rstrip("/") or "/")


def template_regex(path: str) -> re.Pattern:
    parts = [("[^/]+" if re.fullmatch(r"\{[^}/]+\}", p) else re.escape(p)) for p in path.strip("/").split("/")]
    return re.compile("^/" + "/".join(parts) + "/?$")


def parse_endpoint(text: str | None) -> tuple[str, str] | None:
    if not text:
        return None
    m = ENDPOINT_RE.match(text.split("?", 1)[0].strip())
    return (m.group(1), m.group(2)) if m else None


class Sources:
    """File contents on a commit, cached."""

    def __init__(self, sha: str):
        self.sha, self.cache = sha, {}

    def member_at(self, path: str, line: int) -> tuple[str | None, str | None]:
        if not path.endswith(".java"):
            return (None, None)
        if path not in self.cache:
            result = subprocess.run(["git", "-C", str(ROOT), "show", f"{self.sha}:{path}"], capture_output=True, text=True, check=False)
            self.cache[path] = result.stdout if result.returncode == 0 else ""
        return enclosing(self.cache[path], line) if self.cache[path] else (None, None)


def finding(tool, part, label, *, file=None, line=None, cls=None, member=None, endpoint=None) -> dict:
    return {"tool": tool, "part": part, "label": label, "file": file, "line": line,
            "class": cls, "member": member, "endpoint": endpoint}


ARCH_MEMBER = [
    re.compile(r"^(?:Method|Constructor|Field)\s+<([\w.$]+)\.([\w$<>]+)(?:\(|>)"),
    re.compile(r"^([\w.$]+)\.([\w$<>]+)\("),
]


def archunit_member(message: str) -> tuple[str | None, str | None]:
    for pattern in ARCH_MEMBER:
        m = pattern.match(message)
        if m:
            member = m.group(2)
            lam = re.match(r"lambda\$([\w]+)\$\d+$", member)
            return m.group(1), lam.group(1) if lam else member
    return None, None


def load_findings(branch: str, sources: Sources) -> tuple[list[dict], dict]:
    out = RAW / branch
    findings: list[dict] = []
    meta = json.loads((out / "run.json").read_text(encoding="utf-8"))

    for v in json.loads((out / "authguard-archunit.json").read_text(encoding="utf-8"))["violations"]:
        cls, member = archunit_member(v["message"])
        path = APP_JAVA + v["source_file"] if v.get("source_file") else None
        findings.append(finding("AuthGuard", "ArchUnit rules", f"{v['rule']} {cls.rsplit('.', 1)[-1] if cls else '?'}.{member}",
                                file=path, line=v.get("line"), cls=cls, member=member))
    for r in json.loads((out / "authguard-semgrep.json").read_text(encoding="utf-8"))["results"]:
        cls, member = sources.member_at(r["path"], r["start"]["line"])
        rule = r["extra"].get("metadata", {}).get("authguard_id", r["check_id"])
        findings.append(finding("AuthGuard", "AuthGuard Semgrep rules", f"{rule} {Path(r['path']).name}:{r['start']['line']}",
                                file=r["path"], line=r["start"]["line"], cls=cls, member=member))
    for row in json.loads((out / "authguard-authz.json").read_text(encoding="utf-8"))["results"]:
        if row["passed"]:
            continue
        who = f" as {row['persona']}" if row.get("persona") else ""
        findings.append(finding("AuthGuard", "Generated authorization checks", f"{row['kind']} {row['endpoint']}{who}",
                                endpoint=parse_endpoint(row["endpoint"])))
    for r in json.loads((out / "semgrep-default.json").read_text(encoding="utf-8"))["results"]:
        cls, member = sources.member_at(r["path"], r["start"]["line"])
        findings.append(finding("Semgrep p/default", "Semgrep p/default", f"{r['check_id'].rsplit('.', 1)[-1]} {Path(r['path']).name}:{r['start']['line']}",
                                file=r["path"], line=r["start"]["line"], cls=cls, member=member))

    templates = []
    spec = out / "zap" / "openapi.json"
    if spec.is_file():
        templates = sorted(json.loads(spec.read_text(encoding="utf-8"))["paths"], key=lambda p: p.count("{"))
    seen = set()
    for report in ("baseline.json", "api.json"):
        path = out / "zap" / report
        sites = json.loads(path.read_text(encoding="utf-8")).get("site", [])
        for site in sites if isinstance(sites, list) else [sites]:
            for alert in site.get("alerts", []):
                if int(alert.get("riskcode", 0)) < 1:
                    continue
                for inst in alert.get("instances", []):
                    raw_path = re.sub(r"^https?://[^/]+", "", inst.get("uri", "")).split("?", 1)[0] or "/"
                    tpl = next((t for t in templates if template_regex(t).match(raw_path)), raw_path)
                    key = (alert["pluginid"], inst.get("method", "GET"), template_key(tpl))
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(finding("ZAP baseline + API", "ZAP baseline + API",
                                            f"{alert.get('alert') or alert.get('name')} ({alert['riskdesc'].split(' ')[0]}) {inst.get('method', 'GET')} {tpl}",
                                            endpoint=(inst.get("method", "GET"), tpl)))
    return findings, meta


def matches(f: dict, flaw: dict) -> bool:
    if flaw["class"] and flaw["member"] and f["class"] == flaw["class"] and f["member"] == flaw["member"]:
        return True
    flaw_ep = parse_endpoint(flaw.get("endpoint"))
    if flaw_ep and f["endpoint"] and f["endpoint"][0] == flaw_ep[0]:
        if template_key(f["endpoint"][1]) == template_key(flaw_ep[1]) or template_regex(flaw_ep[1]).match(f["endpoint"][1]):
            return True
    if not flaw["class"] and not flaw_ep and f["file"] and f["file"] == flaw["file"]:
        return True
    return False


def score_set(branch: str, flaws: list[dict]) -> dict:
    sha = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", branch], capture_output=True, text=True, check=True).stdout.strip()
    findings, meta = load_findings(branch, Sources(meta_sha := json.loads((RAW / branch / "run.json").read_text())["sha"]))
    for f in findings:
        f["matches"] = [fl["id"] for fl in flaws if matches(f, fl)]
    groups = {t: [f for f in findings if f["tool"] == t] for t in TOOLS}
    groups.update({p: [f for f in findings if f["part"] == p] for p in PARTS})
    caught = {name: sorted({fid for f in fs for fid in f["matches"]}) for name, fs in groups.items()}
    others = set(caught["Semgrep p/default"]) | set(caught["ZAP baseline + API"])
    access = {f["id"] for f in flaws if f["category"] == "access-control"}
    tools_meta = meta["tools"]
    runtime = {
        "AuthGuard": round(sum(tools_meta["authguard"]["timings_s"].values()), 1),
        "ArchUnit rules": tools_meta["authguard"]["timings_s"]["archunit"],
        "AuthGuard Semgrep rules": tools_meta["authguard"]["timings_s"]["semgrep_rules"],
        "Generated authorization checks": tools_meta["authguard"]["timings_s"]["authz"],
        "Semgrep p/default": tools_meta["semgrep"]["timings_s"]["scan"],
        "ZAP baseline + API": round(tools_meta["zap"]["timings_s"]["baseline"] + tools_meta["zap"]["timings_s"]["api"], 1),
    }
    rows = []
    for name in [*TOOLS, *PARTS]:
        fp = [f["label"] for f in groups[name] if not f["matches"]]
        rows.append({
            "tool": name, "is_part": name in PARTS,
            "caught": caught[name], "caught_access_control": sorted(set(caught[name]) & access),
            "only_authguard": sorted(set(caught[name]) - others) if name == "AuthGuard" else None,
            "false_positives": len(fp), "false_positive_findings": fp,
            "findings": len(groups[name]), "runtime_s": runtime[name],
        })
    per_flaw = []
    for fl in flaws:
        per_flaw.append({"id": fl["id"], "title": fl["title"], "category": fl["category"],
                         "by_tool": {t: [f["label"] for f in groups[t] if fl["id"] in f["matches"]] for t in [*TOOLS, *PARTS]}})
    if sha != meta_sha:
        raise SystemExit(f"raw results for {branch} are from {meta_sha[:12]}, the branch is now {sha[:12]}: rerun make bench")
    return {"branch": branch, "sha": sha, "flaws": len(flaws), "access_control_flaws": len(access),
            "rows": rows, "per_flaw": per_flaw, "meta": meta}


def fmt_time(seconds: float) -> str:
    return f"{seconds:.0f} s" if seconds < 120 else f"{seconds / 60:.1f} min"


def table(result: dict) -> list[str]:
    n, a = result["flaws"], result["access_control_flaws"]
    lines = [f"| Tool | Flaws caught (of {n}) | Access-control flaws caught (of {a}) | Caught only by AuthGuard | False positives | Findings | Runtime |",
             "|---|---|---|---|---|---|---|"]
    for r in result["rows"]:
        name = f"&nbsp;&nbsp;{r['tool']}" if r["is_part"] else f"**{r['tool']}**"
        only = str(len(r["only_authguard"])) if r["only_authguard"] is not None else ""
        lines.append(f"| {name} | {len(r['caught'])} | {len(r['caught_access_control'])} | {only} | {r['false_positives']} | {r['findings']} | {fmt_time(r['runtime_s'])} |")
    return lines


def write(report: dict) -> None:
    lines = ["# Benchmark scores", "", "Generated by `benchmark/score.py` from `benchmark/results/raw/`. Do not edit by hand.", "",
             f"- Scored at (UTC): {report['generated_at']}",
             f"- main: `{report['main_sha'][:12]}`; AuthGuard frozen at `{report['freeze_sha'][:12]}` (tag `authguard-freeze`)",
             "- Matching rule: decisions D17 (same class and member, or same endpoint; file for flaws with neither). Tool setup: decisions D18.",
             f"- Semgrep ruleset: p/default, {report['ruleset']['rules']} rules, sha256 `{report['ruleset']['sha256'][:16]}...`",
             f"- ZAP: `{report['zap_image'].split('@')[0]}`, authenticated as {report['zap_auth']}; risk Low and above",
             "- Runtime: wall clock of the tool run on that branch. AuthGuard includes compiling the app; ZAP excludes building and starting the stack.",
             ""]
    for key in ("vulnerable", "holdout"):
        res = report["sets"][key]
        lines += [f"## {SETS[key][0]}, branch `{key}` at `{res['sha'][:12]}`", "", *table(res), ""]
        only = next(r for r in res["rows"] if r["tool"] == "AuthGuard")["only_authguard"]
        lines += [f"Caught only by AuthGuard: {', '.join(only) or 'none'}.", ""]
    combined = report["combined"]
    lines += ["## Both sets together", "", "Shown only next to the separate tables above (D15).", "",
              f"| Tool | Flaws caught (of {combined['flaws']}) | False positives |", "|---|---|---|"]
    for name, row in combined["rows"].items():
        lines.append(f"| {name} | {row['caught']} | {row['false_positives']} |")
    lines.append("")
    for key in ("vulnerable", "holdout"):
        res = report["sets"][key]
        lines += [f"## Evidence per flaw: {SETS[key][0]}", "", "Findings that matched each flaw (D17). A dash means not caught.", "",
                  "| Flaw | AuthGuard | Semgrep p/default | ZAP |", "|---|---|---|---|"]
        for pf in res["per_flaw"]:
            cells = []
            for tool in TOOLS:
                labels = pf["by_tool"][tool]
                cells.append("-" if not labels else "<br>".join(labels[:4]) + (f"<br>(+{len(labels) - 4} more)" if len(labels) > 4 else ""))
            lines.append(f"| {pf['id']} {pf['title']} | " + " | ".join(cells) + " |")
        lines.append("")
    for key in ("vulnerable", "holdout"):
        res = report["sets"][key]
        lines += [f"## False positives: {SETS[key][0]}", "", "Findings that matched no flaw of the set (D17).", ""]
        for r in res["rows"]:
            if r["is_part"]:
                continue
            lines.append(f"- **{r['tool']}** ({r['false_positives']}): " + ("; ".join(r["false_positive_findings"]) or "none"))
        lines.append("")
    (RESULTS / "score.md").write_text("\n".join(lines), encoding="utf-8")
    slim = json.loads(json.dumps(report))
    for res in slim["sets"].values():
        res.pop("meta", None)
    (RESULTS / "score.json").write_text(json.dumps(slim, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    flaws = yaml.safe_load(GROUND_TRUTH.read_text(encoding="utf-8"))["flaws"]
    sets = {}
    for branch, (_, holdout) in SETS.items():
        if not (RAW / branch / "run.json").is_file():
            raise SystemExit(f"no raw results for {branch}: run make bench")
        sets[branch] = score_set(branch, [f for f in flaws if bool(f.get("holdout", False)) == holdout])
    combined_rows = {}
    for name in [*TOOLS, *PARTS]:
        rows = [next(r for r in sets[b]["rows"] if r["tool"] == name) for b in sets]
        combined_rows[name] = {"caught": sum(len(r["caught"]) for r in rows), "false_positives": sum(r["false_positives"] for r in rows)}
    meta_v = sets["vulnerable"]["meta"]
    report = {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "main_sha": meta_v["main_sha"], "freeze_sha": meta_v["freeze_tag"],
        "ruleset": meta_v["tools"]["semgrep"]["ruleset"], "zap_image": meta_v["tools"]["zap"]["image"],
        "zap_auth": meta_v["tools"]["zap"]["authenticated_as"],
        "sets": sets, "combined": {"flaws": sum(s["flaws"] for s in sets.values()), "rows": combined_rows},
    }
    write(report)
    for key in ("vulnerable", "holdout"):
        print(f"\n{SETS[key][0]} ({key})")
        print("\n".join(table(sets[key])).replace("&nbsp;", " "))
    print(f"\nwrote {(RESULTS / 'score.md').relative_to(ROOT)} and .json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
