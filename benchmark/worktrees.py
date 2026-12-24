"""Shared helpers for the benchmark scripts: git calls and detached worktrees per ref.

Worktrees live under $AUTHGUARD_CACHE/worktrees (the SSD cache when scripts/env.sh is sourced),
so the working tree being edited is never touched by a verification run.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True).stdout.strip()


# The frozen AuthGuard commit (decisions D15). The local tag authguard-freeze names it, but tags are
# not pushed, so a fresh clone checks against the commit id itself; where the tag exists it must point here.
FREEZE_COMMIT = "924a553c751b88d781954a04806df10ac5ee4904"


def resolve(ref: str) -> str:
    return git("rev-parse", "--verify", f"{ref}^{{commit}}")


def is_ancestor(older: str, newer: str) -> bool:
    return subprocess.run(["git", "-C", str(ROOT), "merge-base", "--is-ancestor", older, newer], check=False).returncode == 0


def same_tree(sha_a: str, sha_b: str, path: str) -> bool:
    return git("diff", "--name-only", sha_a, sha_b, "--", path) == ""


def cache_dir() -> Path:
    return Path(os.environ.get("AUTHGUARD_CACHE") or ROOT / ".cache")


def logs_dir() -> Path:
    path = cache_dir() / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def prepare_worktree(ref: str, sha: str) -> Path:
    """A fresh detached worktree of `sha`, named after `ref`."""
    path = cache_dir() / "worktrees" / ref.replace("/", "_")
    if path.exists():
        subprocess.run(["git", "-C", str(ROOT), "worktree", "remove", "--force", str(path)], check=False, capture_output=True)
        shutil.rmtree(path, ignore_errors=True)
    git("worktree", "prune")
    path.parent.mkdir(parents=True, exist_ok=True)
    git("worktree", "add", "--detach", "--force", str(path), sha)
    return path
