# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Work out the head and base commits a CI run compares (decisions D19). Prints head=... and base=...,
and appends them to $GITHUB_OUTPUT when set.

  pull_request          head = the merge commit GitHub checked out, base = its first parent (the target branch)
  push                  head = the pushed commit, base = the previous tip (none for a new branch)
  schedule, dispatch    head = the checked-out commit (main), no base: a full scan where every open High blocks
  FLAW_ID set           head = pr/<id>, base = pr/<id>-base, built here from benchmark/flaws/ patches
                        (benchmark/flaws.py build-one, on the checked-out commit); used by flaw-gate.yml
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True).stdout.strip()


def main() -> int:
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    event = json.loads(Path(event_path).read_text(encoding="utf-8")) if event_path and Path(event_path).is_file() else {}
    flaw = os.environ.get("FLAW_ID", "").strip()
    head = git("rev-parse", "HEAD")
    base = ""
    if flaw:
        subprocess.run(["uv", "run", "--quiet", "benchmark/flaws.py", "build-one", "--id", flaw, "--branch", f"pr/{flaw}", "--base", head],
                       cwd=ROOT, check=True)
        head, base = git("rev-parse", f"pr/{flaw}"), git("rev-parse", f"pr/{flaw}-base")
    elif event_name == "pull_request":
        base = git("rev-parse", "HEAD^1")
    elif event_name == "push":
        before = event.get("before", "")
        known = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"{before}^{{commit}}"],
                               capture_output=True, text=True, check=False) if before and set(before) != {"0"} else None
        base = known.stdout.strip() if known and known.returncode == 0 else ""  # new branch, or the old tip was force-pushed away
    print(f"head={head}")
    print(f"base={base}")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(f"head={head}\nbase={base}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
