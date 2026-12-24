# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""The merge gate: read every suite's result.json and decide whether the change may merge (decisions D19).

Usage (from the repo root; in CI the last job of .github/workflows/ci.yml):
    uv run ci/gate.py --results ci-out --head HEAD --base main [--event "$GITHUB_EVENT_PATH"] [--started-at ISO-8601]

Blocks when
  * a suite has no result or could not run (a broken scanner must not pass silently)
  * tests or AuthGuard report anything at the head (policy `any`)
  * another suite reports a High or Critical finding that the base does not have (policy `new-high`)
  * a pull request touches a security control (CONTROL_PATHS in ci/common.py) and has no
    `security-reviewed` label (decisions D15: rule and policy changes need the owner's approval).
    Pushes and local runs list such changes without blocking: on main they arrive through reviewed PRs.

Writes <results>/gate.json and <results>/gate.md, and appends gate.md to $GITHUB_STEP_SUMMARY when set.
Exit code 0 passes, 1 blocks.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from common import CONTROL_PATHS, POLICY, REVIEW_LABEL, ROOT, SUITES, blocking, read_json, write_json


def changed_files(base: str, head: str) -> list[str]:
    out = subprocess.run(["git", "-C", str(ROOT), "diff", "--name-only", base, head], capture_output=True, text=True, check=True)
    return [line for line in out.stdout.splitlines() if line]


def duration(seconds: float | None) -> str:
    if seconds is None:
        return "TBD"
    m, s = divmod(int(round(seconds)), 60)
    return f"{m} min {s:02d} s" if m else f"{s} s"


def location(f: dict) -> str:
    where = f.get("endpoint") or f.get("member") or f.get("file") or ""
    if f.get("file") and f.get("line") and not f.get("endpoint"):
        where = f"{f['file']}:{f['line']}"
    return f" ({where})" if where else ""


def decide(results_dir: Path, suites: list[str], head: str, base: str | None, labels: set[str] | None) -> dict:
    rows, blockers = [], []
    for suite in suites:
        path = results_dir / suite / "result.json"
        if not path.is_file():
            rows.append({"suite": suite, "policy": POLICY[suite], "status": "missing", "head": None, "blocking": None, "seconds": None})
            blockers.append({"suite": suite, "severity": "high", "title": f"no result from the {suite} suite (the job failed before writing one)"})
            continue
        result = read_json(path)
        if result["status"] != "ok":
            rows.append({"suite": suite, "policy": result["policy"], "status": "error", "head": None, "blocking": None, "seconds": result.get("seconds")})
            blockers.append({"suite": suite, "severity": "high", "title": f"the {suite} suite could not run: {result.get('error', '?')}"})
            continue
        block = blocking(result)
        base_side = result.get("base") or {}
        rows.append({"suite": suite, "policy": result["policy"], "status": "ok", "head": len(result["head"]["findings"]),
                     "accepted": sum(1 for f in result["head"]["findings"] if f.get("accepted")),
                     "blocking": len(block), "seconds": result.get("seconds"),
                     "base": "not needed" if base_side.get("skipped") else "commit range" if base_side.get("note")
                     else ("scanned" if base_side else "none")})
        blockers += block

    controls = []
    if base:
        controls = [f for f in changed_files(base, head) if f.startswith(CONTROL_PATHS)]
    # labels is None: not a pull request (a push to main was reviewed as a pull request; a local run
    # reports). Only pull requests are blocked; elsewhere control changes are listed.
    control_block = bool(controls) and labels is not None and REVIEW_LABEL not in labels
    if control_block:
        blockers.append({"suite": "controls", "severity": "high",
                         "title": f"changes security controls without the `{REVIEW_LABEL}` label: {', '.join(controls[:10])}"})
    return {"head": head, "base": base, "rows": rows, "blocking": blockers, "control_changes": controls,
            "control_change_state": ("" if not controls else "not a pull request: listed, not blocking" if labels is None
                                     else "approved by label" if not control_block else "not approved"),
            "verdict": "blocked" if blockers else "passed"}


def markdown(report: dict) -> str:
    lines = [f"## AuthGuard merge gate: {'BLOCKED' if report['verdict'] == 'blocked' else 'passed'}", ""]
    base = f"`{report['base'][:12]}`" if report["base"] else "none"
    lines.append(f"Head `{report['head'][:12]}`, base {base}. Pipeline time from run start to gate: {duration(report.get('pipeline_seconds'))}.")
    lines += ["", "| Suite | Policy | Status | Findings at head | Accepted (reviewed) | Blocking | Base scan | Suite time |",
              "|---|---|---|---|---|---|---|---|"]
    for r in report["rows"]:
        lines.append(f"| {r['suite']} | {r['policy']} | {r['status']} | {'' if r['head'] is None else r['head']} | {r.get('accepted', '')} | "
                     f"{'' if r['blocking'] is None else r['blocking']} | {r.get('base', '')} | {duration(r['seconds'])} |")
    if report["blocking"]:
        lines += ["", "### What blocks", ""]
        for f in report["blocking"][:60]:
            lines.append(f"- **{f['suite']}** [{f['severity']}] {f['title'][:220]}{location(f)}")
        if len(report["blocking"]) > 60:
            lines.append(f"- ... and {len(report['blocking']) - 60} more (see gate.json)")
    if report["control_changes"]:
        lines += ["", f"### Security control changes ({report['control_change_state']})", ""] + [f"- `{p}`" for p in report["control_changes"]]
    lines += ["", "Policy: tests and AuthGuard block on any finding; the other suites block on High or Critical findings "
              "that the base does not have (decisions D19)."]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--results", default="ci-out")
    parser.add_argument("--head", required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--suites", default=",".join(SUITES))
    parser.add_argument("--event", help="GitHub event payload (labels of the pull request)")
    parser.add_argument("--started-at", help="ISO-8601 start of the pipeline, for the pipeline time")
    args = parser.parse_args()

    resolve = lambda ref: subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", f"{ref}^{{commit}}"],
                                         capture_output=True, text=True, check=True).stdout.strip()
    head = resolve(args.head)
    base = resolve(args.base) if args.base else None
    labels = None
    if args.event and Path(args.event).is_file():
        event = json.loads(Path(args.event).read_text(encoding="utf-8"))
        if "pull_request" in event:
            labels = {label["name"] for label in event["pull_request"].get("labels", [])}
    results = Path(args.results)
    report = decide(results, [s for s in args.suites.split(",") if s], head, base, labels)
    if args.started_at:
        started = datetime.fromisoformat(args.started_at.replace("Z", "+00:00"))
        report["pipeline_seconds"] = round((datetime.now(timezone.utc) - started).total_seconds(), 1)
    write_json(results / "gate.json", report)
    text = markdown(report)
    (results / "gate.md").write_text(text, encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(text)
    print(text)
    return 1 if report["verdict"] == "blocked" else 0


if __name__ == "__main__":
    sys.exit(main())
