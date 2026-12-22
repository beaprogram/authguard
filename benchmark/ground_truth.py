# /// script
# requires-python = ">=3.12"
# dependencies = ["pyyaml==6.0.5"]
# ///
"""Validate benchmark/ground-truth.yaml and keep its locations honest.

Usage (from the repo root):
    uv run benchmark/ground_truth.py                                   # schema checks only
    uv run benchmark/ground_truth.py --ref vulnerable --holdout-ref holdout        # also check locations
    uv run benchmark/ground_truth.py --ref vulnerable --holdout-ref holdout --fix  # rewrite stale ones

Two sets live in the file: the original flaws (VULN-NN, on `vulnerable`) and the holdout flaws
(H-NN, `holdout: true`, on `holdout`; decisions D15). Each set is checked on its own branch.

Checks:
  * required fields, unique ids, CWE and OWASP formats, at least MIN_FLAWS original flaws
  * `holdout: true` exactly on H-NN ids
  * secrets flaws carry a planted_value
  * exploit_test names an existing test file that defines that test method
  * with refs: each anchor occurs exactly once in its file on its set's branch; `line` is the
    line it occurs on (1-based); `class` and `member` are the class and member (method,
    constructor or field) enclosing that line in a .java file, and null elsewhere (javasrc.py).
    These are computed, never typed by hand; --fix rewrites them.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

import yaml
from javasrc import enclosing

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "benchmark" / "ground-truth.yaml"
MIN_FLAWS = 15

REQUIRED = [
    "id", "title", "category", "cwe", "owasp_top10_2021", "owasp_api_2023",
    "endpoint", "file", "line", "class", "member", "anchor", "description", "exploit_test",
]
ID_RE = re.compile(r"^(VULN|H)-\d{2}$")
CWE_RE = re.compile(r"^CWE-\d+$")
TOP10_RE = re.compile(r"^A(0[1-9]|10):2021 \S.*$")
API_RE = re.compile(r"^API([1-9]|10):2023 \S.*$")


def load() -> dict:
    with SOURCE.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def schema_errors(doc: dict) -> list[str]:
    errors: list[str] = []
    flaws = doc.get("flaws") or []
    if doc.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    original = [f for f in flaws if not f.get("holdout")]
    if len(original) < MIN_FLAWS:
        errors.append(f"expected at least {MIN_FLAWS} original flaws, found {len(original)}")
    seen: set[str] = set()
    for flaw in flaws:
        fid = flaw.get("id", "<no id>")
        for key in REQUIRED:
            if key not in flaw:
                errors.append(f"{fid}: missing field {key}")
        if not ID_RE.match(str(fid)):
            errors.append(f"{fid}: id must look like VULN-NN or H-NN")
        if bool(flaw.get("holdout", False)) != str(fid).startswith("H-"):
            errors.append(f"{fid}: holdout: true belongs on H-NN ids and only there")
        if fid in seen:
            errors.append(f"{fid}: duplicate id")
        seen.add(fid)
        cwes = flaw.get("cwe")
        if not isinstance(cwes, list) or not cwes or not all(CWE_RE.match(str(c)) for c in cwes):
            errors.append(f"{fid}: cwe must be a non-empty list of CWE-<n>")
        if not TOP10_RE.match(str(flaw.get("owasp_top10_2021", ""))):
            errors.append(f"{fid}: owasp_top10_2021 must look like 'A01:2021 Broken Access Control'")
        api = flaw.get("owasp_api_2023")
        if api is not None and not API_RE.match(str(api)):
            errors.append(f"{fid}: owasp_api_2023 must be null or look like 'API1:2023 ...'")
        if not str(flaw.get("anchor") or "").strip():
            errors.append(f"{fid}: anchor is empty")
        if flaw.get("category") == "secrets" and not flaw.get("planted_value"):
            errors.append(f"{fid}: secrets flaws must list planted_value")
        errors.extend(exploit_test_errors(fid, str(flaw.get("exploit_test") or "")))
    return errors


def exploit_test_errors(fid: str, ref: str) -> list[str]:
    if "#" not in ref:
        return [f"{fid}: exploit_test must be <path>#<method>"]
    path, method = ref.split("#", 1)
    test_file = ROOT / path
    if not test_file.is_file():
        return [f"{fid}: exploit test file not found: {path}"]
    if not re.search(rf"\bvoid\s+{re.escape(method)}\s*\(", test_file.read_text(encoding="utf-8")):
        return [f"{fid}: {path} does not define {method}()"]
    return []


def file_at(ref: str, path: str) -> str | None:
    result = subprocess.run(
        ["git", "-C", str(ROOT), "show", f"{ref}:{path}"],
        capture_output=True, text=True, check=False,
    )
    return result.stdout if result.returncode == 0 else None


def anchor_locations(refs: dict[bool, str], flaws: list[dict]) -> tuple[dict[str, dict], list[str]]:
    """Per flaw id: {line, class, member} computed on the flaw's own set branch."""
    found: dict[str, dict] = {}
    errors: list[str] = []
    for flaw in flaws:
        fid, path, anchor = flaw["id"], flaw["file"], flaw["anchor"]
        ref = refs[bool(flaw.get("holdout", False))]
        text = file_at(ref, path)
        if text is None:
            errors.append(f"{fid}: {path} does not exist on {ref}")
            continue
        hits = [n for n, line in enumerate(text.splitlines(), start=1) if anchor in line]
        if len(hits) != 1:
            errors.append(f"{fid}: anchor {anchor!r} occurs {len(hits)} times in {path} on {ref} (need exactly 1)")
            continue
        cls, member = enclosing(text, hits[0]) if path.endswith(".java") else (None, None)
        if path.endswith(".java") and cls is None:
            errors.append(f"{fid}: anchor line {hits[0]} of {path} is outside any class on {ref}")
        found[fid] = {"line": hits[0], "class": cls, "member": member}
    return found, errors


def rewrite_locations(found: dict[str, dict]) -> int:
    """Replace `line:`, `class:` and `member:` values inside each flaw block, keeping layout."""
    out: list[str] = []
    current: str | None = None
    changed = 0
    for raw in SOURCE.read_text(encoding="utf-8").splitlines(keepends=True):
        id_match = re.match(r"^  - id: ((?:VULN|H)-\d{2})\s*$", raw)
        if id_match:
            current = id_match.group(1)
        field = re.match(r"^    (line|class|member): (.*?)(\s*)$", raw)
        if field and current in found:
            value = found[current][field.group(1)]
            new = f"    {field.group(1)}: {'null' if value is None else value}{field.group(3)}"
            changed += new != raw
            raw = new
        out.append(raw)
    SOURCE.write_text("".join(out), encoding="utf-8")
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ref", help="branch of the original flaws (normally: vulnerable)")
    parser.add_argument("--holdout-ref", help="branch of the holdout flaws (normally: holdout)")
    parser.add_argument("--fix", action="store_true", help="with the refs, rewrite stale locations")
    args = parser.parse_args()
    if bool(args.ref) != bool(args.holdout_ref):
        parser.error("give both --ref and --holdout-ref, or neither")
    if args.fix and not args.ref:
        parser.error("--fix needs --ref and --holdout-ref")

    doc = load()
    errors = schema_errors(doc)
    flaws = doc.get("flaws") or []

    if args.ref and not errors:
        found, anchor_errors = anchor_locations({False: args.ref, True: args.holdout_ref}, flaws)
        errors.extend(anchor_errors)
        stale = {}
        for flaw in flaws:
            loc = found.get(flaw["id"])
            if loc and any(flaw.get(k) != loc[k] for k in ("line", "class", "member")):
                stale[flaw["id"]] = (flaw, loc)
        if stale and args.fix:
            print(f"updated {rewrite_locations(found)} location field(s) from {args.ref} and {args.holdout_ref}")
        else:
            for fid, (flaw, loc) in stale.items():
                errors.append(f"{fid}: recorded line/class/member {flaw.get('line')}/{flaw.get('class')}/{flaw.get('member')}, "
                              f"anchor gives {loc['line']}/{loc['class']}/{loc['member']} (run with --fix)")

    if errors:
        print("ground truth: FAILED", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    holdout = sum(bool(f.get("holdout")) for f in flaws)
    where = f", locations match {args.ref} and {args.holdout_ref}" if args.ref else ""
    print(f"ground truth: OK ({len(flaws) - holdout} original + {holdout} holdout flaws{where})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
