# /// script
# requires-python = ">=3.12"
# dependencies = ["pyyaml==6.0.5"]
# ///
"""Run the generated authorization checks on `main` and on `vulnerable`, and check the outcome.

Expected:
  * the generator's own tests pass on both refs
  * on main: every generated check passes (the app matches the policy, the policy covers the app)
  * on vulnerable: at least one generated check fails

Usage (from the repo root, with scripts/env.sh sourced so Maven and Docker settings apply):
    uv run benchmark/verify_authz.py

Writes benchmark/results/authz-verification.md and .json, plus the raw generator report per ref
(authz-<ref>.json) for the Phase 5 scoring. Every number is computed from this run's output.

Flaw mapping: a failed check counts toward a planted flaw when its endpoint equals the flaw's
`endpoint` in ground-truth.yaml (query string ignored). "access granted" means a request the
policy says must be denied (or must get 401) got a 2xx. "flagged only" means the endpoint failed
a check, but no request proved access: it is missing from the policy, or a probe got another
error status (for example 400 from the generic probe body). Failed checks that match no flaw are listed as unmatched (possible false positives).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import xml.etree.ElementTree as ET

import yaml
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from worktrees import ROOT, is_ancestor, logs_dir, prepare_worktree, resolve, same_tree

RESULTS = ROOT / "benchmark" / "results"
GROUND_TRUTH = ROOT / "benchmark" / "ground-truth.yaml"
GENERATOR_SOURCES = "authguard-testgen"
GENERATOR_REPORT = "authguard-testgen/target/authguard/authz-results.json"
SUITE = "LedgerApiAuthorizationIT"
MAVEN_GOALS = [
    "-B", "-ntp", "-pl", "authguard-testgen", "-am", "verify",
    "-Dauthguard.skipAppTests=true",
    "-Dmaven.test.failure.ignore=true",
]


def junit_cases(worktree: Path) -> dict[str, dict[str, str]]:
    cases: dict[str, dict[str, str]] = {}
    for folder in ("surefire-reports", "failsafe-reports"):
        for report in sorted((worktree / "authguard-testgen" / "target" / folder).glob("TEST-*.xml")):
            for case in ET.parse(report).getroot().iter("testcase"):
                status = next((k for k in ("failure", "error", "skipped") if case.find(k) is not None), "passed")
                cls = case.get("classname", "").rsplit(".", 1)[-1]
                cases.setdefault(cls, {})[case.get("name", "")] = status
    return cases


def check_ref(role: str, ref: str, sha: str) -> dict:
    print(f"{role}: {ref} @ {sha[:12]}", flush=True)
    worktree = prepare_worktree(ref, sha)
    tag = ref.replace("/", "_")
    log = logs_dir() / f"authz-{tag}-maven.log"
    print(f"  mvnw {' '.join(MAVEN_GOALS)}  (log: {log})", flush=True)
    with log.open("w", encoding="utf-8") as fh:
        maven_exit = subprocess.run(["./mvnw", *MAVEN_GOALS], cwd=worktree, stdout=fh, stderr=subprocess.STDOUT, check=False).returncode
    cases = junit_cases(worktree)
    report_file = worktree / GENERATOR_REPORT
    report = json.loads(report_file.read_text(encoding="utf-8")) if report_file.is_file() else None
    suite_errors = [n for n, s in cases.get(SUITE, {}).items() if s == "error"]
    self_tests = {f"{cls}.{n}": s for cls, tests in cases.items() if cls != SUITE for n, s in tests.items()}
    RESULTS.mkdir(parents=True, exist_ok=True)
    if report is not None:
        (RESULTS / f"authz-{tag}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return {"ref": ref, "sha": sha, "maven_exit": maven_exit, "self_tests": self_tests,
            "suite_errors": suite_errors, "report": report}


def problems_for(result: dict, expect_clean: bool) -> list[str]:
    ref, report = result["ref"], result["report"]
    problems = []
    if result["maven_exit"] != 0:
        problems.append(f"{ref}: Maven exited {result['maven_exit']} with test failures ignored, so the build itself broke")
    if not result["self_tests"] or any(s != "passed" for s in result["self_tests"].values()):
        problems.append(f"{ref}: generator self-tests did not all pass")
    if result["suite_errors"]:
        problems.append(f"{ref}: the generated suite had errors (not assertion failures): {result['suite_errors'][:3]}")
    if report is None:
        problems.append(f"{ref}: no generator report; the suite did not run to the end")
    elif expect_clean and report["failed"]:
        problems.append(f"{ref}: expected every generated check to pass, {report['failed']} failed")
    elif not expect_clean and not report["failed"]:
        problems.append(f"{ref}: expected generated checks to fail, none did")
    return problems


def map_flaws(vuln_report: dict | None) -> dict:
    flaws = yaml.safe_load(GROUND_TRUTH.read_text(encoding="utf-8"))["flaws"]
    failed = [row for row in (vuln_report or {}).get("results", []) if not row["passed"]]
    matched: set[int] = set()
    rows = []
    for flaw in flaws:
        if flaw["category"] != "access-control" or flaw.get("holdout"):
            continue
        endpoint = (flaw.get("endpoint") or "").split("?", 1)[0]
        hits = [i for i, row in enumerate(failed) if row["endpoint"] == endpoint]
        matched.update(hits)
        granted = any(failed[i]["kind"] != "coverage" and 200 <= failed[i]["status"] < 300 for i in hits)
        detection = "access granted" if granted else ("flagged only" if hits else "not detected")
        rows.append({"id": flaw["id"], "title": flaw["title"], "endpoint": flaw.get("endpoint"),
                     "detection": detection, "failed_checks": len(hits)})
    unmatched = [failed[i] for i in range(len(failed)) if i not in matched]
    return {"flaws": rows, "unmatched_failures": unmatched}


def write_reports(report: dict) -> None:
    safe, vuln = report["refs"]["safe"], report["refs"]["vulnerable"]
    def summary(side: dict) -> str:
        r = side["report"]
        return "no report" if r is None else f"{r['checks']} checks, {r['passed']} passed, {r['failed']} failed"
    failed = [row for row in (vuln["report"] or {}).get("results", []) if not row["passed"]]
    by_kind = Counter(row["kind"] for row in failed)
    lines = [
        "# Generated authorization checks: verification",
        "",
        "Generated by `benchmark/verify_authz.py`. Do not edit by hand.",
        "",
        f"- Run at (UTC): {report['generated_at']}",
        f"- Safe ref: `{safe['ref']}` at `{safe['sha'][:12]}`",
        f"- Vulnerable ref: `{vuln['ref']}` at `{vuln['sha'][:12]}`",
        f"- Generator and policy identical on both refs: {'yes' if report['generator_identical'] else 'NO'}",
        f"- Generator self-tests passed on {safe['ref']}: {sum(s == 'passed' for s in safe['self_tests'].values())} of {len(safe['self_tests'])}",
        f"- Generator self-tests passed on {vuln['ref']}: {sum(s == 'passed' for s in vuln['self_tests'].values())} of {len(vuln['self_tests'])}",
        f"- {safe['ref']}: {summary(safe)}",
        f"- {vuln['ref']}: {summary(vuln)}",
        f"- Failed checks on {vuln['ref']} by kind: " + (", ".join(f"{k} {v}" for k, v in sorted(by_kind.items())) or "none"),
        f"- Result: **{'OK' if report['ok'] else 'FAILED'}**",
        "",
        f"## Failed checks on {vuln['ref']}",
        "",
        "| Kind | Endpoint | Case | Persona | Expected | Status |",
        "|---|---|---|---|---|---|",
    ]
    for row in failed:
        lines.append(f"| {row['kind']} | `{row['endpoint']}` | {row['case'] or ''} | {row['persona'] or ''} | {row['expected'] or ''} | "
                     f"{row['status'] if row['status'] >= 0 else row['detail']} |")
    mapping = report["flaw_mapping"]
    counts = Counter(row["detection"] for row in mapping["flaws"])
    lines += [
        "",
        "## Access-control flaws in ground-truth.yaml",
        "",
        f"Access granted: {counts['access granted']}; flagged only: {counts['flagged only']}; "
        f"not detected: {counts['not detected']}; of {len(mapping['flaws'])}. "
        f"Failed checks matching no flaw: {len(mapping['unmatched_failures'])}.",
        "",
        "| Flaw | Endpoint | Detection | Failed checks |",
        "|---|---|---|---|",
    ]
    for row in mapping["flaws"]:
        lines.append(f"| {row['id']} {row['title']} | `{row['endpoint']}` | {row['detection']} | {row['failed_checks']} |")
    if mapping["unmatched_failures"]:
        lines += ["", "Unmatched failed checks:", ""]
        lines += [f"- {row['kind']} `{row['endpoint']}` {row['persona'] or ''}: {row['detail']}" for row in mapping["unmatched_failures"]]
    lines += ["", "Raw generator reports: `authz-<ref>.json` in this folder.", ""]
    if report["problems"]:
        lines += ["## Problems", ""] + [f"- {p}" for p in report["problems"]] + [""]
    (RESULTS / "authz-verification.md").write_text("\n".join(lines), encoding="utf-8")
    slim = {**report, "refs": {k: {kk: vv for kk, vv in v.items() if kk != "report"} for k, v in report["refs"].items()}}
    (RESULTS / "authz-verification.json").write_text(json.dumps(slim, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--safe-ref", default="main")
    parser.add_argument("--vulnerable-ref", default="vulnerable")
    args = parser.parse_args()

    shas = {"safe": resolve(args.safe_ref), "vulnerable": resolve(args.vulnerable_ref)}
    problems: list[str] = []
    if not is_ancestor(shas["safe"], shas["vulnerable"]):
        problems.append(f"{args.vulnerable_ref} is not based on the current {args.safe_ref}: rebase it first")
    generator_identical = same_tree(shas["safe"], shas["vulnerable"], GENERATOR_SOURCES)
    if not generator_identical:
        problems.append(f"generator or policy differ between {args.safe_ref} and {args.vulnerable_ref}")

    safe = check_ref("safe", args.safe_ref, shas["safe"])
    vuln = check_ref("vulnerable", args.vulnerable_ref, shas["vulnerable"])
    problems += problems_for(safe, expect_clean=True) + problems_for(vuln, expect_clean=False)
    report = {"generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
              "refs": {"safe": safe, "vulnerable": vuln}, "generator_identical": generator_identical,
              "flaw_mapping": map_flaws(vuln["report"]),
              "problems": problems, "ok": not problems}
    write_reports(report)
    print(f"wrote {RESULTS.relative_to(ROOT)}/authz-verification.md and .json")
    if problems:
        print("authz verification: FAILED", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print(f"authz verification: OK (all checks pass on {args.safe_ref}; {vuln['report']['failed']} fail on {args.vulnerable_ref})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
