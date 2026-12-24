# /// script
# requires-python = ">=3.12"
# dependencies = ["pyyaml==6.0.5"]
# ///
"""Planted flaws as patch files: the source of truth for the `vulnerable` and `holdout` branches.

Each flaw is one patch, benchmark/flaws/<set>/<id>.patch, applied in id order on top of main.
The branches are build output: they are rebuilt from the patches on demand and never pushed,
so main can move freely and nothing ever needs a force-push (decisions D13).

Usage (from the repo root):
    uv run benchmark/flaws.py build  --set vulnerable   # rebuild local branch `vulnerable` from main + patches
    uv run benchmark/flaws.py build  --set holdout
    uv run benchmark/flaws.py check  --set vulnerable   # patches apply, and match the branch tree if it exists
    uv run benchmark/flaws.py export --set vulnerable   # write patches from the commits main..vulnerable
    uv run benchmark/flaws.py build-one --id VULN-01 --branch pr/VULN-01   # one flaw as a pull request

build-one builds two local branches: <branch>-base = main + the flaw's prerequisites, and
<branch> = that base + the flaw. Prerequisites are found mechanically: the earlier patches of the
same set that touch a file the flaw (or another prerequisite) touches. Most flaws have none, so
<branch>-base is main.

Rules checked on every build and export:
  * one patch per flaw of that set in benchmark/ground-truth.yaml, subject "<id>: ..."
  * patches never touch tests, AuthGuard, the benchmark or CI (test sources must stay identical)
Builds are reproducible: fixed committer identity, committer date = author date, so the same
main and the same patches always give the same commit ids.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml
from worktrees import ROOT, cache_dir, git, resolve

FLAWS_DIR = ROOT / "benchmark" / "flaws"
GROUND_TRUTH = ROOT / "benchmark" / "ground-truth.yaml"
SETS = {"vulnerable": False, "holdout": True}  # set name -> value of the ground-truth `holdout` flag
FORBIDDEN = ("app/src/test/", "authguard-rules/", "authguard-testgen/", "benchmark/", ".github/")
COMMITTER = {"GIT_COMMITTER_NAME": "AuthGuard flaw builder", "GIT_COMMITTER_EMAIL": "flaws@authguard.invalid"}
SUBJECT_RE = re.compile(r"^Subject: \[PATCH[^\]]*\] ((?:VULN|H)-\d{2}): ", re.MULTILINE)
PATH_RE = re.compile(r"^diff --git a/(\S+) b/(\S+)$", re.MULTILINE)


def flaw_ids(set_name: str) -> list[str]:
    flaws = yaml.safe_load(GROUND_TRUTH.read_text(encoding="utf-8"))["flaws"]
    return [f["id"] for f in flaws if bool(f.get("holdout", False)) == SETS[set_name]]


def patch_problems(set_name: str, patches: dict[str, str]) -> list[str]:
    """`patches` maps flaw id to patch text."""
    problems = []
    expected = flaw_ids(set_name)
    missing = sorted(set(expected) - set(patches))
    extra = sorted(set(patches) - set(expected))
    if missing:
        problems.append(f"no patch for {', '.join(missing)}")
    if extra:
        problems.append(f"patches for ids not in the {set_name} set of ground-truth.yaml: {', '.join(extra)}")
    for fid, text in patches.items():
        subject = SUBJECT_RE.search(text)
        if not subject or subject.group(1) != fid:
            problems.append(f"{fid}: patch subject must start with '{fid}: '")
        for a, b in PATH_RE.findall(text):
            for path in {a, b}:
                if path.startswith(FORBIDDEN):
                    problems.append(f"{fid}: touches {path}; flaw patches may not change {', '.join(FORBIDDEN)}")
    return problems


def read_patches(set_name: str) -> dict[str, str]:
    folder = FLAWS_DIR / set_name
    return {p.stem: p.read_text(encoding="utf-8") for p in sorted(folder.glob("*.patch"))}


def touched(text: str) -> set[str]:
    return {path for pair in PATH_RE.findall(text) for path in pair}


def prerequisites(set_name: str, fid: str) -> list[str]:
    """Earlier patches of the set that touch a file the flaw or another prerequisite touches."""
    patches = read_patches(set_name)
    if fid not in patches:
        raise SystemExit(f"no patch {fid} in the {set_name} set")
    earlier = [i for i in sorted(patches) if i < fid]
    files = touched(patches[fid])
    chosen: set[str] = set()
    changed = True
    while changed:
        changed = False
        for i in earlier:
            if i not in chosen and touched(patches[i]) & files:
                chosen.add(i)
                files |= touched(patches[i])
                changed = True
    return sorted(chosen)


def build(set_name: str, base: str, update_branch: bool, ids: list[str] | None = None, branch: str | None = None) -> str:
    patches = read_patches(set_name)
    problems = patch_problems(set_name, patches)
    if problems:
        raise SystemExit("flaw patches: FAILED\n" + "\n".join(f"  - {p}" for p in problems))
    if ids is not None:
        patches = {i: patches[i] for i in ids}
    branch = branch or set_name
    base_sha = resolve(base)
    if not patches:
        if update_branch:
            git("branch", "-f", branch, base_sha)
        return base_sha
    work = cache_dir() / "worktrees" / f"build-{branch.replace('/', '_')}"
    if work.exists():
        subprocess.run(["git", "-C", str(ROOT), "worktree", "remove", "--force", str(work)], check=False, capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    git("worktree", "prune")
    work.parent.mkdir(parents=True, exist_ok=True)
    git("worktree", "add", "--detach", "--force", str(work), base_sha)
    try:
        files = [str(FLAWS_DIR / set_name / f"{fid}.patch") for fid in sorted(patches)]
        env = {**os.environ, **COMMITTER}
        result = subprocess.run(
            ["git", "-C", str(work), "-c", "core.autocrlf=false", "am", "--3way", "--quiet",
             "--committer-date-is-author-date", *files],
            env=env, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            subprocess.run(["git", "-C", str(work), "am", "--abort"], check=False, capture_output=True)
            raise SystemExit(f"flaw patches: FAILED, a patch of the {set_name} set no longer applies on {base}:\n"
                             f"{result.stdout}{result.stderr}\nRefresh it: see benchmark/README.md, 'Changing a planted flaw'.")
        head = subprocess.run(["git", "-C", str(work), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    finally:
        subprocess.run(["git", "-C", str(ROOT), "worktree", "remove", "--force", str(work)], check=False, capture_output=True)
        git("worktree", "prune")
    if update_branch:
        git("branch", "-f", branch, head)
    return head


def export(set_name: str, base: str, ref: str) -> int:
    commits = git("rev-list", "--reverse", f"{resolve(base)}..{resolve(ref)}").split()
    texts: dict[str, str] = {}
    for sha in commits:
        text = subprocess.run(["git", "-C", str(ROOT), "format-patch", "-1", "--stdout", "--zero-commit",
                               "--no-signature", "--full-index", sha], capture_output=True, text=True, check=True).stdout
        subject = SUBJECT_RE.search(text)
        if not subject:
            raise SystemExit(f"{sha[:12]}: commit subject must start with VULN-NN: or H-NN:")
        texts[subject.group(1)] = text
    problems = patch_problems(set_name, texts)
    if problems:
        raise SystemExit("flaw patches: FAILED\n" + "\n".join(f"  - {p}" for p in problems))
    folder = FLAWS_DIR / set_name
    folder.mkdir(parents=True, exist_ok=True)
    for old in folder.glob("*.patch"):
        old.unlink()
    for fid, text in texts.items():
        (folder / f"{fid}.patch").write_text(text, encoding="utf-8")
    return len(texts)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["build", "check", "export", "build-one"])
    parser.add_argument("--set", choices=sorted(SETS), dest="set_name")
    parser.add_argument("--id", help="build-one: the flaw id (VULN-NN or H-NN)")
    parser.add_argument("--branch", help="build-one: the local branch to point at the result")
    parser.add_argument("--base", default="main")
    parser.add_argument("--from-ref", help="export: the branch to export (default: the set name)")
    args = parser.parse_args()

    if args.command == "build-one":
        if not args.id or not args.branch:
            parser.error("build-one needs --id and --branch")
        set_name = "holdout" if args.id.startswith("H-") else "vulnerable"
        pre = prerequisites(set_name, args.id)
        base_head = build(set_name, args.base, update_branch=True, ids=pre, branch=f"{args.branch}-base")
        head = build(set_name, base_head, update_branch=True, ids=[args.id], branch=args.branch)
        print(f"flaw patches: built {args.branch}-base = {args.base} + [{', '.join(pre)}] at {base_head[:12]}")
        print(f"flaw patches: built {args.branch} = {args.branch}-base + {args.id} at {head[:12]}")
        return 0
    if not args.set_name:
        parser.error("--set is required")
    if args.command == "export":
        count = export(args.set_name, args.base, args.from_ref or args.set_name)
        print(f"exported {count} patch(es) to {(FLAWS_DIR / args.set_name).relative_to(ROOT)}")
        return 0
    if args.command == "build":
        head = build(args.set_name, args.base, update_branch=True)
        print(f"flaw patches: built {args.set_name} = {args.base} + {len(read_patches(args.set_name))} patch(es) at {head[:12]}")
        return 0
    head = build(args.set_name, args.base, update_branch=False)
    exists = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"refs/heads/{args.set_name}"],
                            capture_output=True, check=False).returncode == 0
    if exists and git("diff", "--name-only", head, args.set_name):
        print(f"flaw patches: FAILED, {args.base} + patches differs from branch {args.set_name}:", file=sys.stderr)
        print(git("diff", "--stat", head, args.set_name), file=sys.stderr)
        return 1
    same = f", same tree as branch {args.set_name}" if exists else ""
    print(f"flaw patches: OK ({args.set_name}: {len(read_patches(args.set_name))} patch(es) apply on {args.base}{same})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
