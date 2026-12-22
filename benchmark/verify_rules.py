# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Run AuthGuard's rules on `main` and on `vulnerable`, and check the expected outcome.

Expected:
  * the rules' own tests pass on both refs (ArchUnit self-tests and `semgrep --test`)
  * on main: every ArchUnit rule passes and the custom Semgrep rules report nothing
  * on vulnerable: the rules fail the build (at least one ArchUnit or Semgrep finding)

Usage (from the repo root, with scripts/env.sh sourced so Maven and Docker settings apply):
    uv run benchmark/verify_rules.py

Writes benchmark/results/rules-verification.md and .json, plus the raw tool output per ref
(rules-<ref>-archunit.json, rules-<ref>-semgrep.json) for the Phase 5 scoring. Every number is
computed from the outputs of this run.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from worktrees import ROOT, is_ancestor, logs_dir, prepare_worktree, resolve, same_tree

RESULTS = ROOT / "benchmark" / "results"
RULE_SOURCES = "authguard-rules"
SCAN_TARGET = "app/src/main"
APP_SOURCE_ROOT = "app/src/main/java/"
ARCHUNIT_REPORT = "authguard-rules/target/authguard/archunit-violations.json"
MAVEN_GOALS = [
    "-B", "-ntp", "-pl", "authguard-rules", "-am", "verify",
    "-Dauthguard.skipAppTests=true",
    "-Dmaven.test.failure.ignore=true",
]
SEMGREP_SCAN = ["scan", "--config", "authguard-rules/semgrep", "--metrics=off", "--json", "--quiet", SCAN_TARGET]
SEMGREP_TEST = ["--test", "authguard-rules/semgrep"]


def known_rules() -> list[str]:
    """Every rule id defined in the sources, so rules that never fire still show up in the report."""
    arch = re.findall(r'"(AG-ARCH-\d+)"', (ROOT / "authguard-rules/src/main/java/dev/authguard/rules/AuthGuardRules.java").read_text(encoding="utf-8"))
    sem = [m for f in sorted((ROOT / "authguard-rules/semgrep").glob("*.yaml"))
           for m in re.findall(r"authguard_id:\s*(AG-SEM-\d+)", f.read_text(encoding="utf-8"))]
    return sorted(set(arch) | set(sem))


def run(cmd: list[str], cwd: Path, log: Path, stdout_to: Path | None = None) -> int:
    print(f"  {' '.join(cmd)}  (log: {log})", flush=True)
    with log.open("w", encoding="utf-8") as err:
        if stdout_to is None:
            return subprocess.run(cmd, cwd=cwd, stdout=err, stderr=subprocess.STDOUT, check=False).returncode
        with stdout_to.open("w", encoding="utf-8") as out:
            return subprocess.run(cmd, cwd=cwd, stdout=out, stderr=err, check=False).returncode


def junit_cases(worktree: Path) -> dict[str, dict[str, str]]:
    """{test class simple name: {test name: status}} from the rules module's surefire reports."""
    cases: dict[str, dict[str, str]] = {}
    for report in sorted((worktree / "authguard-rules" / "target" / "surefire-reports").glob("TEST-*.xml")):
        for case in ET.parse(report).getroot().iter("testcase"):
            status = next((kind for kind in ("failure", "error", "skipped") if case.find(kind) is not None), "passed")
            cls = case.get("classname", "").rsplit(".", 1)[-1]
            cases.setdefault(cls, {})[case.get("name", "")] = status
    return cases


def semgrep_findings(raw: dict) -> list[dict]:
    findings = []
    for result in raw.get("results", []):
        findings.append({
            "rule": result["extra"].get("metadata", {}).get("authguard_id", result["check_id"]),
            "check_id": result["check_id"].rsplit(".", 1)[-1] if "." in result["check_id"] else result["check_id"],
            "file": result["path"],
            "line": result["start"]["line"],
        })
    return findings


def check_ref(role: str, ref: str, sha: str) -> dict:
    print(f"{role}: {ref} @ {sha[:12]}", flush=True)
    worktree = prepare_worktree(ref, sha)
    tag = ref.replace("/", "_")
    logs = logs_dir()

    maven_exit = run(["./mvnw", *MAVEN_GOALS], worktree, logs / f"rules-{tag}-maven.log")
    cases = junit_cases(worktree)
    archunit_raw = json.loads((worktree / ARCHUNIT_REPORT).read_text(encoding="utf-8")) if (worktree / ARCHUNIT_REPORT).is_file() else None

    semgrep_test_exit = run([str(worktree / "scripts" / "semgrep.sh"), *SEMGREP_TEST], worktree, logs / f"rules-{tag}-semgrep-test.log")
    semgrep_out = logs / f"rules-{tag}-semgrep.json"
    semgrep_exit = run([str(worktree / "scripts" / "semgrep.sh"), *SEMGREP_SCAN], worktree, logs / f"rules-{tag}-semgrep.log", semgrep_out)
    semgrep_raw = json.loads(semgrep_out.read_text(encoding="utf-8")) if semgrep_out.stat().st_size else None

    archunit = [
        {"rule": v["rule"], "file": APP_SOURCE_ROOT + v["source_file"] if v["source_file"] else "", "line": v["line"], "message": v["message"]}
        for v in (archunit_raw or {}).get("violations", [])
    ]
    semgrep = semgrep_findings(semgrep_raw or {})
    ledger_cases = cases.get("LedgerApiRulesTest", {})
    self_tests = {name: status for cls, tests in cases.items() if cls != "LedgerApiRulesTest" for name, status in tests.items()}

    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"rules-{tag}-archunit.json").write_text(json.dumps(archunit, indent=2) + "\n", encoding="utf-8")
    (RESULTS / f"rules-{tag}-semgrep.json").write_text(json.dumps(semgrep, indent=2) + "\n", encoding="utf-8")

    return {
        "ref": ref,
        "sha": sha,
        "maven_exit": maven_exit,
        "archunit_report_found": archunit_raw is not None,
        "semgrep_test_exit": semgrep_test_exit,
        "semgrep_exit": semgrep_exit,
        "semgrep_errors": len((semgrep_raw or {}).get("errors", [])) if semgrep_raw is not None else None,
        "self_tests": self_tests,
        "ledger_rule_tests": ledger_cases,
        "archunit": archunit,
        "semgrep": semgrep,
    }


def problems_for(result: dict, expect_clean: bool) -> list[str]:
    ref = result["ref"]
    problems = []
    if result["maven_exit"] != 0:
        problems.append(f"{ref}: Maven exited {result['maven_exit']} with test failures ignored, so the build itself broke")
    if not result["archunit_report_found"]:
        problems.append(f"{ref}: ArchUnit report missing; LedgerApiRulesTest did not run")
    if not result["self_tests"] or any(s != "passed" for s in result["self_tests"].values()):
        problems.append(f"{ref}: rule self-tests did not all pass: {result['self_tests']}")
    if result["semgrep_test_exit"] != 0:
        problems.append(f"{ref}: semgrep --test failed (exit {result['semgrep_test_exit']})")
    if result["semgrep_errors"] is None or result["semgrep_errors"] > 0 or result["semgrep_exit"] != 0:
        problems.append(f"{ref}: Semgrep scan did not complete cleanly (exit {result['semgrep_exit']}, errors {result['semgrep_errors']})")
    findings = len(result["archunit"]) + len(result["semgrep"])
    failing_rule_tests = [n for n, s in result["ledger_rule_tests"].items() if s != "passed"]
    if expect_clean:
        if findings or failing_rule_tests:
            problems.append(f"{ref}: expected no findings, got {findings}; failing rule tests: {failing_rule_tests}")
    elif not findings:
        problems.append(f"{ref}: expected the rules to fail the build, but they found nothing")
    return problems


def write_reports(report: dict) -> None:
    safe, vuln = report["refs"]["safe"], report["refs"]["vulnerable"]
    rules = sorted(set(known_rules()) | {f["rule"] for side in (safe, vuln) for f in side["archunit"] + side["semgrep"]})
    counts = {side["ref"]: Counter(f["rule"] for f in side["archunit"] + side["semgrep"]) for side in (safe, vuln)}
    lines = [
        "# Rules verification",
        "",
        "Generated by `benchmark/verify_rules.py`. Do not edit by hand.",
        "",
        f"- Run at (UTC): {report['generated_at']}",
        f"- Safe ref: `{safe['ref']}` at `{safe['sha'][:12]}`",
        f"- Vulnerable ref: `{vuln['ref']}` at `{vuln['sha'][:12]}`",
        f"- Rule sources identical on both refs: {'yes' if report['rules_identical'] else 'NO'}",
        f"- Rule self-tests passed on {safe['ref']}: {sum(s == 'passed' for s in safe['self_tests'].values())} of {len(safe['self_tests'])}",
        f"- Rule self-tests passed on {vuln['ref']}: {sum(s == 'passed' for s in vuln['self_tests'].values())} of {len(vuln['self_tests'])}",
        f"- `semgrep --test` exit code: {safe['ref']} {safe['semgrep_test_exit']}, {vuln['ref']} {vuln['semgrep_test_exit']}",
        f"- Findings on {safe['ref']}: {len(safe['archunit']) + len(safe['semgrep'])}",
        f"- Findings on {vuln['ref']}: {len(vuln['archunit']) + len(vuln['semgrep'])} ({len(vuln['archunit'])} ArchUnit, {len(vuln['semgrep'])} Semgrep)",
        f"- Result: **{'OK' if report['ok'] else 'FAILED'}**",
        "",
        f"| Rule | Findings on {safe['ref']} | Findings on {vuln['ref']} |",
        "|---|---|---|",
    ]
    for rule in rules:
        lines.append(f"| {rule} | {counts[safe['ref']][rule]} | {counts[vuln['ref']][rule]} |")
    lines += ["", f"## Findings on {vuln['ref']}", "", "| Rule | Location |", "|---|---|"]
    for finding in sorted(vuln["archunit"] + vuln["semgrep"], key=lambda f: (f["rule"], f["file"], f["line"])):
        lines.append(f"| {finding['rule']} | `{finding['file']}:{finding['line']}` |")
    lines += ["", "Raw findings with messages: `rules-<ref>-archunit.json` and `rules-<ref>-semgrep.json` in this folder.", ""]
    if report["problems"]:
        lines += ["## Problems", ""] + [f"- {p}" for p in report["problems"]] + [""]
    (RESULTS / "rules-verification.md").write_text("\n".join(lines), encoding="utf-8")
    (RESULTS / "rules-verification.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--safe-ref", default="main")
    parser.add_argument("--vulnerable-ref", default="vulnerable")
    args = parser.parse_args()

    shas = {"safe": resolve(args.safe_ref), "vulnerable": resolve(args.vulnerable_ref)}
    problems: list[str] = []
    if not is_ancestor(shas["safe"], shas["vulnerable"]):
        problems.append(f"{args.vulnerable_ref} is not based on the current {args.safe_ref}: rebase it first")
    rules_identical = same_tree(shas["safe"], shas["vulnerable"], RULE_SOURCES)
    if not rules_identical:
        problems.append(f"rule sources differ between {args.safe_ref} and {args.vulnerable_ref}")

    safe = check_ref("safe", args.safe_ref, shas["safe"])
    vuln = check_ref("vulnerable", args.vulnerable_ref, shas["vulnerable"])
    problems += problems_for(safe, expect_clean=True) + problems_for(vuln, expect_clean=False)

    report = {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "refs": {"safe": safe, "vulnerable": vuln},
        "rules_identical": rules_identical,
        "problems": problems,
        "ok": not problems,
    }
    write_reports(report)
    print(f"wrote {RESULTS.relative_to(ROOT)}/rules-verification.md and .json")
    if problems:
        print("rules verification: FAILED", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    found = len(vuln["archunit"]) + len(vuln["semgrep"])
    print(f"rules verification: OK (0 findings on {args.safe_ref}, {found} on {args.vulnerable_ref}; self-tests pass on both)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
