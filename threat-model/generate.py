# /// script
# requires-python = ">=3.12"
# dependencies = ["pyyaml==6.0.5", "jsonschema==4.26.0"]
# ///
"""Generate the Threat Dragon model and the markdown summary from threats.yaml.

Usage (from the repo root):
    uv run threat-model/generate.py           # write both outputs
    uv run threat-model/generate.py --check   # fail if outputs are stale or invalid

Checks performed every run:
  * every threat references a known element or flow, and has a valid STRIDE type and status
  * mitigated threats name a control; accepted threats give a reason
  * every verified_by entry points at an existing test file that defines that test method
  * every gated_by entry names a CI suite of ci/scan.py (SUITES in ci/common.py), whose gate blocks
    the threat in every pull request (decisions D19)
  * the generated JSON validates against the vendored Threat Dragon v2 schema
All numbers in threats.md are computed here, never typed by hand.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from collections import Counter
from pathlib import Path

import jsonschema
import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SOURCE = HERE / "threats.yaml"
SCHEMA = HERE / "schema" / "threat-dragon-v2.schema.json"
OUT_JSON = HERE / "ledger-api.threat-dragon.json"
OUT_MD = HERE / "threats.md"

STRIDE = [
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information disclosure",
    "Denial of service",
    "Elevation of privilege",
]
STATUSES = {"mitigated", "accepted"}
SEVERITIES = {"High", "Medium", "Low"}
NAMESPACE = uuid.UUID("5d0b8f2e-6c55-4a43-9a8e-2b8e2a6c1f00")


def stable_id(key: str) -> str:
    """Deterministic UUID so regenerating does not churn the JSON."""
    return str(uuid.uuid5(NAMESPACE, key))


class ModelError(Exception):
    pass


def load() -> dict:
    return yaml.safe_load(SOURCE.read_text(encoding="utf-8"))


def test_exists(ref: str) -> bool:
    path, _, method = ref.partition("#")
    file = ROOT / path
    if not method or not file.is_file():
        return False
    return re.search(rf"\bvoid\s+{re.escape(method)}\s*\(", file.read_text(encoding="utf-8")) is not None


def validate_source(model: dict) -> list[str]:
    errors: list[str] = []
    element_ids = {e["id"] for e in model["elements"]} | {f["id"] for f in model["flows"]}
    seen: set[str] = set()
    for t in model["threats"]:
        tid = t.get("id", "?")
        if tid in seen:
            errors.append(f"{tid}: duplicate id")
        seen.add(tid)
        if t.get("element") not in element_ids:
            errors.append(f"{tid}: unknown element {t.get('element')!r}")
        if t.get("stride") not in STRIDE:
            errors.append(f"{tid}: stride must be one of {STRIDE}")
        if t.get("severity") not in SEVERITIES:
            errors.append(f"{tid}: severity must be one of {sorted(SEVERITIES)}")
        if t.get("status") not in STATUSES:
            errors.append(f"{tid}: status must be one of {sorted(STATUSES)}")
        if t.get("status") == "mitigated" and not t.get("control"):
            errors.append(f"{tid}: mitigated threats need a control")
        if t.get("status") == "accepted" and not t.get("reason"):
            errors.append(f"{tid}: accepted threats need a reason")
        for ref in t.get("verified_by") or []:
            if not test_exists(ref):
                errors.append(f"{tid}: test not found: {ref}")
        for suite in t.get("gated_by") or []:
            if suite not in ci_suites():
                errors.append(f"{tid}: gated_by names no CI suite: {suite!r} (known: {ci_suites()})")
        if t.get("status") == "mitigated" and not (t.get("verified_by") or t.get("pending")):
            errors.append(f"{tid}: mitigated threat has neither a test nor a pending verification")
    return errors


def ci_suites() -> list[str]:
    """The suite names of the CI pipeline, read from ci/common.py so there is one list."""
    m = re.search(r"^SUITES = \[([^\]]*)\]", (ROOT / "ci" / "common.py").read_text(encoding="utf-8"), re.M)
    return re.findall(r'"([a-z]+)"', m.group(1)) if m else []


# ------------------------------------------------------------------ Threat Dragon JSON


def td_threat(t: dict) -> dict:
    accepted = t["status"] == "accepted"
    mitigation = f"Accepted risk: {t['reason']}" if accepted else t["control"]
    if t.get("verified_by"):
        tests = ", ".join(ref.split("/")[-1] for ref in t["verified_by"])
        mitigation += f" Verified by: {tests}."
    elif t.get("pending"):
        mitigation += f" Verification pending: {t['pending']}."
    if t.get("gated_by"):
        mitigation += f" Gated in CI by: {', '.join(t['gated_by'])} (decisions D19)."
    return {
        "id": stable_id("threat/" + t["id"]),
        "number": int(t["id"].lstrip("T")),
        "title": f"{t['id']} {t['title']}",
        "type": t["stride"],
        "modelType": "STRIDE",
        "severity": t["severity"],
        # Threat Dragon has no "accepted" status. An accepted risk is still an open risk.
        "status": "Open" if accepted else "Mitigated",
        "score": "Accepted" if accepted else "",
        "description": t["description"],
        "mitigation": mitigation,
    }


def threats_by_element(model: dict) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for t in model["threats"]:
        grouped.setdefault(t["element"], []).append(td_threat(t))
    return grouped


def stroke(threats: list[dict]) -> dict:
    has_open = any(t["status"] == "Open" for t in threats)
    return {"stroke": "red" if has_open else "#333333", "strokeWidth": 3 if has_open else 1.5,
            "strokeDasharray": ""}  # schema requires a string here; "" draws a solid line


def element_cell(e: dict, threats: list[dict], z: int) -> dict:
    shape = e["shape"]
    has_open = any(t["status"] == "Open" for t in threats)
    data = {
        "name": e["name"],
        "description": e.get("description", ""),
        "type": {"actor": "tm.Actor", "process": "tm.Process", "store": "tm.Store"}[shape],
        "isTrustBoundary": False,
        "outOfScope": False,
        "reasonOutOfScope": "",
        "threats": threats,
        "hasOpenThreats": has_open,
    }
    if shape == "actor":
        data["providesAuthentication"] = False
        size = {"width": 160, "height": 80}
        attrs = {"text": {"text": e["name"]}, "body": stroke(threats)}
    elif shape == "process":
        data.update({"handlesCardPayment": False, "handlesGoodsOrServices": False, "isWebApplication": True,
                     "privilegeLevel": ""})
        size = {"width": 120, "height": 120}
        attrs = {"text": {"text": e["name"]}, "body": stroke(threats)}
    else:
        data.update({"isALog": False, "storesCredentials": bool(e.get("storesCredentials")),
                     "isEncrypted": bool(e.get("isEncrypted")), "isSigned": False})
        size = {"width": 160, "height": 80}
        attrs = {"text": {"text": e["name"]}, "topLine": stroke(threats), "bottomLine": stroke(threats)}
    return {
        "position": e["position"],
        "size": size,
        "attrs": attrs,
        "shape": shape,
        "zIndex": z,
        "id": stable_id("element/" + e["id"]),
        "data": data,
    }


def flow_cell(f: dict, threats: list[dict], z: int) -> dict:
    has_open = any(t["status"] == "Open" for t in threats)
    line = {"stroke": "red" if has_open else "#333333", "strokeWidth": 1, "targetMarker": {"name": "block"}}
    return {
        "shape": "flow",
        "attrs": {"line": line},
        "width": 200,
        "height": 100,
        "zIndex": z,
        "connector": "smooth",
        "data": {
            "type": "tm.Flow",
            "name": f["name"],
            "description": "",
            "outOfScope": False,
            "reasonOutOfScope": "",
            "protocol": f["protocol"],
            "isEncrypted": bool(f["encrypted"]),
            "isPublicNetwork": bool(f["public"]),
            "hasOpenThreats": has_open,
            "isTrustBoundary": False,
            "threats": threats,
        },
        "id": stable_id("flow/" + f["id"]),
        "labels": [{"position": 0.5, "attrs": {"label": {"text": f"{f['name']} ({f['protocol']})"}}}],
        "source": {"cell": stable_id("element/" + f["source"])},
        "target": {"cell": stable_id("element/" + f["target"])},
        "vertices": [],
    }


def boundary_cell(b: dict, z: int) -> dict:
    return {
        "shape": "trust-boundary-curve",
        "attrs": {"line": {"targetMarker": "", "sourceMarker": ""}},
        "width": 200,
        "height": 100,
        "zIndex": z,
        "connector": "smooth",
        "labels": [{"attrs": {"text": {"text": b["name"]}}}],
        "data": {"type": "tm.Boundary", "name": b["name"], "description": "", "isTrustBoundary": True,
                 "hasOpenThreats": False},
        "id": stable_id("boundary/" + b["id"]),
        "source": b["source"],
        "target": b["target"],
        "vertices": [],
    }


def to_threat_dragon(model: dict) -> dict:
    grouped = threats_by_element(model)
    cells: list[dict] = []
    z = 1
    for e in model["elements"]:
        cells.append(element_cell(e, grouped.get(e["id"], []), z))
        z += 1
    for f in model["flows"]:
        cells.append(flow_cell(f, grouped.get(f["id"], []), z))
        z += 1
    for b in model["boundaries"]:
        cells.append(boundary_cell(b, z))
        z += 1
    return {
        "version": "2.0",
        "summary": {
            "title": model["title"],
            "owner": model["owner"],
            "description": model["description"],
            "id": 0,
        },
        "detail": {
            "contributors": [{"name": model["owner"]}],
            "diagrams": [
                {
                    "id": 0,
                    "title": "ledger-api data flow",
                    "diagramType": "STRIDE",
                    "placeholder": "New STRIDE diagram description",
                    "thumbnail": "./public/content/images/thumbnail.stride.jpg",
                    "version": "2.0",
                    "cells": cells,
                }
            ],
            "diagramTop": 1,
            "reviewer": model.get("reviewer", ""),
            "threatTop": len(model["threats"]),
        },
    }


# ------------------------------------------------------------------ markdown


def md_escape(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def to_markdown(model: dict) -> str:
    threats = model["threats"]
    names = {e["id"]: e["name"].replace("\n", " ") for e in model["elements"]}
    names.update({f["id"]: f"flow: {f['name']}" for f in model["flows"]})
    total = len(threats)
    mitigated = [t for t in threats if t["status"] == "mitigated"]
    accepted = [t for t in threats if t["status"] == "accepted"]
    tested = [t for t in threats if t.get("verified_by")]
    tested_mitigated = [t for t in mitigated if t.get("verified_by")]
    pending = [t for t in mitigated if not t.get("verified_by")]
    test_refs = sum(len(t.get("verified_by") or []) for t in threats)
    gated = [t for t in threats if t.get("gated_by")]
    per_stride = Counter(t["stride"] for t in threats)

    def pct(part: int, whole: int) -> str:
        return f"{100 * part / whole:.1f}%" if whole else "n/a"

    lines = [
        "# ledger-api threat model (STRIDE)",
        "",
        "<!-- GENERATED by threat-model/generate.py from threats.yaml. Do not edit by hand. -->",
        "",
        "Source: [`threats.yaml`](threats.yaml). Threat Dragon model: "
        "[`ledger-api.threat-dragon.json`](ledger-api.threat-dragon.json) "
        "(open it in OWASP Threat Dragon v2).",
        "",
        "## Summary",
        "",
        "| Measure | Value |",
        "|---|---|",
        f"| Threats | {total} |",
        f"| Mitigated | {len(mitigated)} |",
        f"| Accepted (with reason) | {len(accepted)} |",
        f"| Threats with at least one verifying automated test | {len(tested)} of {total} ({pct(len(tested), total)}) |",
        f"| Mitigated threats with a verifying test | {len(tested_mitigated)} of {len(mitigated)} "
        f"({pct(len(tested_mitigated), len(mitigated))}) |",
        f"| Mitigated threats whose verification is pending a later phase | {len(pending)} |",
        f"| Test references (all checked to exist) | {test_refs} |",
        f"| Threats also gated by a CI scan suite (D19) | {len(gated)} |",
        "",
        "| STRIDE category | Threats |",
        "|---|---|",
    ]
    lines += [f"| {s} | {per_stride.get(s, 0)} |" for s in STRIDE]
    lines += [
        "",
        "## Threats",
        "",
        "| ID | STRIDE | Element | Threat | Severity | Status | Control or reason | Verified by |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for t in threats:
        if t["status"] == "accepted":
            status, control = "Accepted", t["reason"]
        else:
            status, control = "Mitigated", t["control"]
        if t.get("verified_by"):
            verified = "<br>".join(
                f"`{Path(ref.split('#')[0]).stem}#{ref.split('#')[1]}`" for ref in t["verified_by"])
        elif t.get("pending"):
            verified = f"TBD ({md_escape(t['pending'])})"
        else:
            verified = "None (accepted)"
        if t.get("gated_by"):
            verified += f"<br>CI gate: {', '.join(t['gated_by'])}"
        lines.append(
            f"| {t['id']} | {t['stride']} | {md_escape(names[t['element']])} | **{md_escape(t['title'])}**: "
            f"{md_escape(t['description'])} | {t['severity']} | {status} | {md_escape(control)} | {verified} |")
    lines.append("")
    return "\n".join(lines)


# ------------------------------------------------------------------ main


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify outputs are current; write nothing")
    args = parser.parse_args()

    model = load()
    errors = validate_source(model)
    if errors:
        print("threats.yaml has problems:", *errors, sep="\n  ", file=sys.stderr)
        return 1

    td = to_threat_dragon(model)
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    validator_cls = jsonschema.validators.validator_for(schema)
    schema_errors = sorted(validator_cls(schema).iter_errors(td), key=lambda e: list(e.path))
    if schema_errors:
        for err in schema_errors[:20]:
            print(f"schema: {'/'.join(map(str, err.path))}: {err.message}", file=sys.stderr)
        return 1

    json_text = json.dumps(td, indent=2, ensure_ascii=False) + "\n"
    md_text = to_markdown(model)

    if args.check:
        stale = [p.name for p, text in ((OUT_JSON, json_text), (OUT_MD, md_text))
                 if not p.exists() or p.read_text(encoding="utf-8") != text]
        if stale:
            print(f"Stale: {', '.join(stale)}. Run: uv run threat-model/generate.py", file=sys.stderr)
            return 1
        print(f"Threat model OK: {len(model['threats'])} threats, outputs current, schema valid.")
        return 0

    OUT_JSON.write_text(json_text, encoding="utf-8")
    OUT_MD.write_text(md_text, encoding="utf-8")
    print(f"Wrote {OUT_JSON.relative_to(ROOT)} and {OUT_MD.relative_to(ROOT)} "
          f"({len(model['threats'])} threats, schema valid).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
