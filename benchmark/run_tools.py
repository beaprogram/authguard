# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Run every benchmarked tool on one built flaw branch and keep the raw output (decisions D18).

Usage (from the repo root, scripts/env.sh sourced; normally through `make bench`):
    uv run benchmark/run_tools.py --branch vulnerable
    uv run benchmark/run_tools.py --branch holdout --tools authguard,semgrep

Tools:
  authguard  frozen ArchUnit rules, AuthGuard Semgrep rules, generated authorization checks
  semgrep    Semgrep with the public p/default ruleset (downloaded once, then offline)
  zap        OWASP ZAP baseline and API scans of the branch's Compose stack, on localhost only

Refuses to run if authguard-rules/ or authguard-testgen/ differ from the authguard-freeze tag on
main or on the branch (decisions D15), or if the branch is not built on the current main.
Writes benchmark/results/raw/<branch>/: raw tool output, run.json (commits, timings, versions).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from worktrees import ROOT, cache_dir, git, is_ancestor, logs_dir, prepare_worktree, resolve, same_tree

FREEZE_TAG = "authguard-freeze"
FROZEN = ("authguard-rules", "authguard-testgen")
RAW = ROOT / "benchmark" / "results" / "raw"
RULESET_URL = "https://semgrep.dev/c/p/default"
SEMGREP_TARGETS = ["app/src/main", "app/pom.xml", "app/Dockerfile", "compose.yaml", "infra/terraform"]
ZAP_TARGET = "http://localhost:8080"
COMPOSE_PROJECT = "authguard-bench"
MVN_COMMON = ["-B", "-ntp", "-Dauthguard.skipAppTests=true", "-Dmaven.test.failure.ignore=true"]


def image(name: str) -> str:
    for line in (ROOT / "images.env").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{name} missing from images.env")


def run(cmd: list[str], cwd: Path, log: Path, stdout_to: Path | None = None, env: dict | None = None) -> tuple[int, float]:
    print(f"  {' '.join(cmd[:6])}{' ...' if len(cmd) > 6 else ''}  (log: {log.name})", flush=True)
    start = time.monotonic()
    with log.open("w", encoding="utf-8") as err:
        if stdout_to is None:
            code = subprocess.run(cmd, cwd=cwd, stdout=err, stderr=subprocess.STDOUT, env=env, check=False).returncode
        else:
            with stdout_to.open("w", encoding="utf-8") as out:
                code = subprocess.run(cmd, cwd=cwd, stdout=out, stderr=err, env=env, check=False).returncode
    return code, round(time.monotonic() - start, 1)


def freeze_problems(branch_sha: str) -> list[str]:
    if subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"refs/tags/{FREEZE_TAG}"],
                      capture_output=True, check=False).returncode != 0:
        return [f"tag {FREEZE_TAG} does not exist"]
    tag = resolve(FREEZE_TAG)
    problems = []
    for label, sha in (("main", resolve("main")), ("the branch", branch_sha)):
        for path in FROZEN:
            if not same_tree(tag, sha, path):
                problems.append(f"{path}/ on {label} differs from {FREEZE_TAG}")
    return problems


def run_authguard(work: Path, out: Path, logs: Path, tag: str) -> dict:
    timings, exits = {}, {}
    exits["archunit"], timings["archunit"] = run(["./mvnw", *MVN_COMMON, "-pl", "authguard-rules", "-am", "verify"], work, logs / f"bench-{tag}-archunit.log")
    report = work / "authguard-rules/target/authguard/archunit-violations.json"
    shutil.copy(report, out / "authguard-archunit.json") if report.is_file() else None
    exits["semgrep_rules"], timings["semgrep_rules"] = run(
        [str(work / "scripts/semgrep.sh"), "scan", "--config", "authguard-rules/semgrep", "--metrics=off", "--json", "--quiet", "app/src/main"],
        work, logs / f"bench-{tag}-authguard-semgrep.log", out / "authguard-semgrep.json")
    exits["authz"], timings["authz"] = run(["./mvnw", *MVN_COMMON, "-pl", "authguard-testgen", "-am", "verify"], work, logs / f"bench-{tag}-authz.log")
    report = work / "authguard-testgen/target/authguard/authz-results.json"
    shutil.copy(report, out / "authguard-authz.json") if report.is_file() else None
    missing = [n for n in ("authguard-archunit.json", "authguard-semgrep.json", "authguard-authz.json") if not (out / n).is_file() or not (out / n).stat().st_size]
    return {"timings_s": timings, "exits": exits, "missing_outputs": missing}


def ruleset() -> tuple[Path, str, int]:
    path = cache_dir() / "semgrep" / "p-default.json"
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        print(f"  downloading {RULESET_URL} (rules only; no code is sent)", flush=True)
        with urllib.request.urlopen(RULESET_URL, timeout=120) as response:
            data = response.read()
        json.loads(data)
        path.write_bytes(data)
    data = path.read_bytes()
    return path, hashlib.sha256(data).hexdigest(), len(json.loads(data)["rules"])


def run_semgrep(work: Path, out: Path, logs: Path, tag: str) -> dict:
    rules, digest, count = ruleset()
    local = work / ".bench" / "p-default.json"
    local.parent.mkdir(exist_ok=True)
    shutil.copy(rules, local)
    code, seconds = run([str(work / "scripts/semgrep.sh"), "scan", "--config", ".bench/p-default.json", "--metrics=off", "--json", "--quiet", *SEMGREP_TARGETS],
                        work, logs / f"bench-{tag}-semgrep-default.log", out / "semgrep-default.json")
    return {"timings_s": {"scan": seconds}, "exits": {"scan": code}, "ruleset": {"source": RULESET_URL, "sha256": digest, "rules": count}}


def in_app_namespace(container: str, zap_image: str, code: str) -> subprocess.CompletedProcess:
    """Run Python in the pinned ZAP image inside the app container's network namespace (localhost only)."""
    return subprocess.run(["docker", "run", "--rm", "--network", f"container:{container}", zap_image, "python3", "-c", code],
                          capture_output=True, text=True, check=False)


def wait_healthy(container: str, zap_image: str, timeout_s: int = 300) -> bool:
    code = ("import urllib.request,time\n"
            f"end=time.time()+{timeout_s}\n"
            "while time.time()<end:\n"
            "    try:\n"
            f"        b=urllib.request.urlopen('{ZAP_TARGET}/actuator/health',timeout=3).read()\n"
            "        if b'\"UP\"' in b: raise SystemExit(0)\n"
            "    except OSError: pass\n"
            "    time.sleep(2)\n"
            "raise SystemExit(1)\n")
    return in_app_namespace(container, zap_image, code).returncode == 0


def login(container: str, zap_image: str, username: str, password: str) -> str:
    code = ("import urllib.request,json\n"
            f"r=urllib.request.Request('{ZAP_TARGET}/auth/login',data=json.dumps({{'username':'{username}','password':'{password}'}}).encode(),"
            "headers={'Content-Type':'application/json'})\n"
            "print(json.loads(urllib.request.urlopen(r,timeout=10).read())['access_token'])\n")
    result = in_app_namespace(container, zap_image, code)
    if result.returncode != 0:
        raise SystemExit(f"login as {username} failed: {result.stderr.strip()[-300:]}")
    return result.stdout.strip()


def run_zap(work: Path, out: Path, logs: Path, tag: str) -> dict:
    if urlparse(ZAP_TARGET).hostname != "localhost":
        raise SystemExit("ZAP may only target localhost")
    zap_image = image("ZAP_IMAGE")
    if subprocess.run(["docker", "image", "inspect", zap_image], capture_output=True, check=False).returncode != 0:
        print(f"  pulling {zap_image} (not timed)", flush=True)
        for attempt in range(3):  # Docker Hub downloads occasionally break off; the digest pin keeps retries safe
            if subprocess.run(["docker", "pull", "-q", zap_image], capture_output=True, check=False).returncode == 0:
                break
            time.sleep(10)
        else:
            raise SystemExit(f"could not pull {zap_image}")
    zap_dir = out / "zap"
    zap_dir.mkdir(exist_ok=True)
    os.chmod(zap_dir, 0o777)  # ZAP writes as its own user inside the container
    subprocess.run([sys.executable, str(ROOT / "benchmark/zap/openapi_from_source.py"), str(work / "app/src/main/java"), str(zap_dir / "openapi.json")], check=True)
    compose = ["docker", "compose", "-p", COMPOSE_PROJECT, "-f", "compose.yaml", "-f", str(ROOT / "benchmark/zap/compose.bench.yaml")]
    timings, exits = {}, {}
    try:
        for attempt in range(3):  # the image build downloads Maven and dependencies; retry broken downloads
            exits["stack_up"], timings["stack_build_and_start"] = run([*compose, "up", "-d", "--build"], work, logs / f"bench-{tag}-stack.log")
            if exits["stack_up"] == 0:
                break
            subprocess.run([*compose, "down", "-v"], cwd=work, capture_output=True, check=False)
        container = subprocess.run([*compose, "ps", "-q", "ledger-api"], cwd=work, capture_output=True, text=True, check=False).stdout.strip()
        if exits["stack_up"] != 0 or not container or not wait_healthy(container, zap_image):
            subprocess.run([*compose, "logs", "--no-color", "ledger-api"], cwd=work, stdout=(logs / f"bench-{tag}-app.log").open("w"), stderr=subprocess.STDOUT, check=False)
            raise SystemExit(f"the {tag} stack did not start; see {logs / f'bench-{tag}-stack.log'} and bench-{tag}-app.log")
        token = login(container, zap_image, "alice", "alice-dev-password")
        zap = ["docker", "run", "--rm", "--network", f"container:{container}", "-v", f"{zap_dir}:/zap/wrk:rw",
               "-e", "ZAP_AUTH_HEADER=Authorization", "-e", f"ZAP_AUTH_HEADER_VALUE=Bearer {token}", zap_image]
        exits["baseline"], timings["baseline"] = run([*zap, "zap-baseline.py", "-t", ZAP_TARGET, "-J", "baseline.json", "-I"], work, logs / f"bench-{tag}-zap-baseline.log")
        exits["api"], timings["api"] = run([*zap, "zap-api-scan.py", "-t", "/zap/wrk/openapi.json", "-f", "openapi", "-J", "api.json", "-I"], work, logs / f"bench-{tag}-zap-api.log")
        subprocess.run([*compose, "logs", "--no-color", "ledger-api"], cwd=work, stdout=(logs / f"bench-{tag}-app.log").open("w"), stderr=subprocess.STDOUT, check=False)
    finally:
        subprocess.run([*compose, "down", "-v"], cwd=work, capture_output=True, check=False)
    missing = [n for n in ("baseline.json", "api.json") if not (zap_dir / n).is_file()]
    return {"timings_s": timings, "exits": exits, "image": zap_image, "authenticated_as": "alice (USER)", "missing_outputs": missing}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--branch", required=True, choices=["vulnerable", "holdout"])
    parser.add_argument("--tools", default="authguard,semgrep,zap")
    args = parser.parse_args()
    tools = [t for t in args.tools.split(",") if t]

    sha, main_sha = resolve(args.branch), resolve("main")
    problems = freeze_problems(sha)
    if not is_ancestor(main_sha, sha):
        problems.append(f"{args.branch} is not built on the current main: run `make flaws`")
    if problems:
        print("benchmark run refused:", *problems, sep="\n  - ", file=sys.stderr)
        return 1

    out = RAW / args.branch
    if set(tools) == {"authguard", "semgrep", "zap"} and out.exists():
        shutil.rmtree(out)  # a full run starts from scratch
    out.mkdir(parents=True, exist_ok=True)
    run_file = out / "run.json"
    record = json.loads(run_file.read_text(encoding="utf-8")) if run_file.is_file() else {}
    if record.get("sha") != sha:
        record = {}
    record.update({"branch": args.branch, "sha": sha, "main_sha": main_sha, "freeze_tag": resolve(FREEZE_TAG)})
    record.setdefault("tools", {})

    work = prepare_worktree(f"bench-{args.branch}", sha)
    logs = logs_dir()
    runners = {"authguard": run_authguard, "semgrep": run_semgrep, "zap": run_zap}
    for tool in tools:
        print(f"{args.branch} @ {sha[:12]}: {tool}", flush=True)
        result = runners[tool](work, out, logs, args.branch)
        result["finished_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        record["tools"][tool] = result
        run_file.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        if result.get("missing_outputs"):
            print(f"  missing output: {result['missing_outputs']}", file=sys.stderr)
            return 1
    print(f"wrote {out.relative_to(ROOT)}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
