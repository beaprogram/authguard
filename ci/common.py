"""Shared pieces of the CI scan suites and the merge gate (decisions D19).

A finding is a dict with these keys:
  suite, tool, rule     where it comes from
  severity              critical, high, medium, low or info
  title                 one line for people
  file, line            location in the repository, when there is one (line is never used to compare)
  member                "Class.member" for findings in Java code, when known
  endpoint              "METHOD /path/{template}" for findings about an HTTP endpoint
  fingerprint           what identifies the finding across commits: tool, rule and a location
                        without line numbers (member, endpoint, file, package, resource)

Gate policy per suite:
  any       every finding at the head blocks (tests, AuthGuard)
  new-high  a High or Critical finding blocks when the head has more of it than the base
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "benchmark"))

ACCEPTED_FILE = ROOT / "ci" / "accepted-findings.yaml"

SUITES = ["tests", "authguard", "semgrep", "trivy", "gitleaks", "checkov", "zap"]
POLICY = {"tests": "any", "authguard": "any", "semgrep": "new-high", "trivy": "new-high",
          "gitleaks": "new-high", "checkov": "new-high", "zap": "new-high"}
SEVERITIES = ["critical", "high", "medium", "low", "info"]
BLOCKING_SEVERITIES = {"critical", "high"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}

# Files that define the security controls themselves. A pull request that changes one is blocked
# until a reviewer adds the `security-reviewed` label (decisions D15 and D19).
CONTROL_PATHS = ("authguard-rules/", "authguard-testgen/", ".gitleaks.toml", "ci/", ".github/", "images.env",
                 "scripts/semgrep.sh")
REVIEW_LABEL = "security-reviewed"


def fingerprint(*parts: object) -> str:
    return "|".join("" if p is None else str(p) for p in parts)


def secret_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def finding(suite: str, tool: str, rule: str, severity: str, title: str, fp: str, *, file: str | None = None,
            line: int | None = None, member: str | None = None, endpoint: str | None = None, **extra) -> dict:
    if severity not in SEVERITIES:
        raise ValueError(f"unknown severity {severity!r}")
    return {"suite": suite, "tool": tool, "rule": rule, "severity": severity, "title": title,
            "file": file, "line": line if line and line > 0 else None, "member": member, "endpoint": endpoint,
            "fingerprint": fingerprint(tool, rule, fp), **extra}


def is_blocking_class(f: dict, policy: str) -> bool:
    if f.get("accepted"):
        return False
    return policy == "any" or f["severity"] in BLOCKING_SEVERITIES


def accepted_entries() -> list[dict]:
    """Reviewed false positives and accepted risks (ci/accepted-findings.yaml), each with a reason (D20)."""
    import yaml  # only the scan needs it

    if not ACCEPTED_FILE.is_file():
        return []
    entries = yaml.safe_load(ACCEPTED_FILE.read_text(encoding="utf-8")).get("accepted") or []
    for e in entries:
        missing = [k for k in ("suite", "fingerprint", "kind", "reason", "reviewed") if not e.get(k)]
        if missing or e["kind"] not in ("false-positive", "accepted-risk"):
            raise ValueError(f"ci/accepted-findings.yaml: entry {e.get('fingerprint')!r} needs suite, fingerprint, "
                             f"kind (false-positive or accepted-risk), reason, reviewed; missing or invalid: {missing or ['kind']}")
    return entries


def apply_accepted(suite: str, findings: list[dict]) -> list[dict]:
    """Mark findings listed in ci/accepted-findings.yaml (they stay visible, never block); return stale entries."""
    entries = [e for e in accepted_entries() if e["suite"] == suite]
    used = set()
    for f in findings:
        for i, e in enumerate(entries):
            if f["fingerprint"] == e["fingerprint"]:
                f["accepted"] = {"kind": e["kind"], "reason": e["reason"], "reviewed": str(e["reviewed"])}
                used.add(i)
    return [e for i, e in enumerate(entries) if i not in used]


def new_blocking(result: dict) -> list[dict]:
    """Blocking-class findings at the head that the base does not have as often (multiset difference)."""
    policy = result["policy"]
    head = [f for f in result["head"]["findings"] if is_blocking_class(f, policy)]
    base = result.get("base") or {}
    base_counts = Counter(f["fingerprint"] for f in base.get("findings", []) if is_blocking_class(f, policy))
    seen: Counter = Counter()
    out = []
    for f in head:
        seen[f["fingerprint"]] += 1
        if seen[f["fingerprint"]] > base_counts[f["fingerprint"]]:
            out.append(f)
    return out


def blocking(result: dict) -> list[dict]:
    """What blocks a merge for this suite: every finding for `any`, new High/Critical for `new-high`."""
    if result["policy"] == "any":
        return [f for f in result["head"]["findings"]]
    return new_blocking(result)


def sarif(suite: str, findings: list[dict], version: str) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rule_id = f"{f['tool']}/{f['rule']}"
        rule = rules.setdefault(rule_id, {
            "id": rule_id, "name": re.sub(r"[^A-Za-z0-9]+", "", f["rule"].title()) or "Finding",
            "shortDescription": {"text": f["title"][:200]},
            "properties": {"security-severity": SECURITY_SEVERITY[f["severity"]], "tags": ["security", suite]}})
        if float(SECURITY_SEVERITY[f["severity"]]) > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = SECURITY_SEVERITY[f["severity"]]
        location = {"physicalLocation": {"artifactLocation": {"uri": f["file"] or "README.md"},
                                         "region": {"startLine": f["line"] or 1}}}
        if f.get("member") or f.get("endpoint"):
            location["logicalLocations"] = [{"fullyQualifiedName": f.get("member") or f.get("endpoint")}]
        results.append({"ruleId": rule_id, "level": SARIF_LEVEL[f["severity"]], "message": {"text": f["title"]},
                        "locations": [location],
                        "partialFingerprints": {"authguardFingerprint/v1": hashlib.sha256(f["fingerprint"].encode()).hexdigest()}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": f"AuthGuard CI {suite}", "version": version,
                                          "rules": list(rules.values())}},
                      "automationDetails": {"id": f"authguard-ci/{suite}/"},
                      "results": results}]}


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def read_json(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def image(name: str, root: Path = ROOT) -> str:
    for line in (root / "images.env").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{name} missing from images.env")
