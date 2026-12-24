"""Downloads for the benchmark and CI: the Semgrep p/default ruleset and the MITRE CWE catalog.

Both are public data and nothing is sent but the request. TLS is verified against certifi's CA
bundle (pinned in each script's dependencies), so a Python without system certificates works too.
"""

from __future__ import annotations

import hashlib
import json
import ssl
import urllib.request
from pathlib import Path

import certifi
import yaml

from worktrees import cache_dir

RULESET_URL = "https://semgrep.dev/c/p/default"


def fetch(url: str, timeout: int = 180) -> bytes:
    context = ssl.create_default_context(cafile=certifi.where())
    request = urllib.request.Request(url, headers={"User-Agent": "authguard-benchmark"})
    with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
        return response.read()


def rules_sha256(rules: list) -> str:
    """Hash of the rules themselves, independent of how the registry serialized them (JSON or YAML)."""
    return hashlib.sha256(json.dumps(rules, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def ruleset() -> tuple[Path, str, int]:
    """The p/default ruleset as JSON in $AUTHGUARD_CACHE/semgrep/p-default.json (downloaded once):
    path, SHA-256 of the rules (rules_sha256) and the number of rules."""
    path = cache_dir() / "semgrep" / "p-default.json"
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        print(f"  downloading {RULESET_URL} (rules only; no code is sent)", flush=True)
        data = fetch(RULESET_URL, timeout=120)
        try:
            doc = json.loads(data)
        except json.JSONDecodeError:
            doc = yaml.safe_load(data)  # the registry answers some clients with YAML
        if not isinstance(doc, dict) or not doc.get("rules"):
            raise SystemExit(f"{RULESET_URL} returned no rules")
        path.write_text(json.dumps({"rules": doc["rules"]}, default=str), encoding="utf-8")
    rules = json.loads(path.read_text(encoding="utf-8"))["rules"]
    return path, rules_sha256(rules), len(rules)
