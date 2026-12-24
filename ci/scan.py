# /// script
# requires-python = ">=3.12"
# dependencies = ["pyyaml==6.0.5", "certifi==2026.11.20"]
# ///
"""Run one CI scan suite on a head commit and, when needed, its base commit (decisions D19).

Usage (from the repo root; locally through `make ci`, in CI from .github/workflows/ci.yml):
    uv run ci/scan.py --suite semgrep --head HEAD --base main --out ci-out
    uv run ci/scan.py --suite gitleaks --head HEAD --base ""        # no base: whole history / head only

Suites (all scanners are the pinned images from images.env, decisions D4):
  tests      pins, threat model, ground truth, ledger-api unit and integration tests (incl. exploit tests)
  authguard  frozen ArchUnit rules, AuthGuard Semgrep rules, generated authorization checks
  semgrep    Semgrep with the public p/default ruleset
  trivy      dependencies (source tree) and the built ledger-api image; CycloneDX SBOMs of both
  gitleaks   secrets in the commits base..head
  checkov    Terraform and the Dockerfile
  zap        ZAP baseline and API scans of the Compose stack, as alice, on localhost only

Each commit is scanned in its own detached worktree, so the working tree is never touched. The base
is scanned only when the head has a finding of the blocking class (High/Critical, or any finding for
tests and authguard), since otherwise nothing at the head can be new.

Writes <out>/<suite>/result.json (normalized findings for head and base, see ci/common.py),
<out>/<suite>/<suite>.sarif (head findings) and raw reports of the head under <out>/<suite>/raw/.
Exit code: 0 nothing blocks, 1 something blocks (the gate decides the merge), 2 the suite could not run.
--cache reuses results per (suite, commit tree, scanner version) from $AUTHGUARD_CACHE/ci-scan (local runs).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import yaml
from common import (POLICY, ROOT, SUITES, apply_accepted, blocking, finding, image, is_blocking_class, read_json, sarif,
                    secret_hash, write_json)

from download import ruleset
from javasrc import line_members  # benchmark/javasrc.py, on sys.path via common
from worktrees import cache_dir, git, logs_dir, prepare_worktree, resolve

SEMGREP_TARGETS = ["app/src/main", "app/pom.xml", "app/Dockerfile", "compose.yaml", "infra/terraform"]
ZAP_TARGET = "http://localhost:8080"
APP_JAVA = "app/src/main/java/"
MVN = ["./mvnw", "-B", "-ntp"]
SCANNER_FILES = ["ci/scan.py", "ci/common.py", "ci/compose.ci.yaml", "images.env", "benchmark/javasrc.py",
                 "benchmark/zap/openapi_from_source.py"]


class ScanError(Exception):
    pass


# ---------------------------------------------------------------- helpers

def log_path(name: str) -> Path:
    return logs_dir() / f"ci-{name}.log"


def run(cmd: list[str], cwd: Path, log: Path, stdout_to: Path | None = None, env: dict | None = None,
        timeout: int = 3600) -> int:
    print(f"    $ {' '.join(cmd[:7])}{' ...' if len(cmd) > 7 else ''}", flush=True)
    with log.open("a", encoding="utf-8") as err:
        err.write(f"\n$ {' '.join(cmd)}\n")
        err.flush()
        if stdout_to is None:
            return subprocess.run(cmd, cwd=cwd, stdout=err, stderr=subprocess.STDOUT, env=env, check=False, timeout=timeout).returncode
        with stdout_to.open("w", encoding="utf-8") as out:
            return subprocess.run(cmd, cwd=cwd, stdout=out, stderr=err, env=env, check=False, timeout=timeout).returncode


def docker_pull(ref: str) -> None:
    if subprocess.run(["docker", "image", "inspect", ref], capture_output=True, check=False).returncode == 0:
        return
    for _ in range(3):  # Docker Hub downloads occasionally break off; the digest pin keeps retries safe
        if subprocess.run(["docker", "pull", "-q", ref], capture_output=True, check=False).returncode == 0:
            return
        time.sleep(10)
    raise ScanError(f"could not pull {ref}")


class Members:
    """`Class.member` for a line of a Java file in a worktree."""

    def __init__(self, work: Path):
        self.work = work
        self.cache: dict[str, list] = {}

    def at(self, path: str, line: int | None) -> str | None:
        if not path.endswith(".java") or not line:
            return None
        if path not in self.cache:
            file = self.work / path
            self.cache[path] = line_members(file.read_text(encoding="utf-8")) if file.is_file() else []
        members = self.cache[path]
        if not 1 <= line <= len(members):
            return None
        cls, member = members[line - 1]
        return f"{cls}.{member}" if cls and member else cls

    def text(self, path: str, line: int | None) -> str:
        file = self.work / path
        if not line or not file.is_file():
            return ""
        lines = file.read_text(encoding="utf-8", errors="replace").splitlines()
        return " ".join(lines[line - 1].split()) if 1 <= line <= len(lines) else ""


def code_location(members: Members, path: str, line: int | None) -> str:
    """A location without line numbers: the enclosing member in Java, else the normalized source line."""
    return members.at(path, line) or f"{path}:{secret_hash(members.text(path, line))}"


def build_image(work: Path, tree: str, log: Path) -> str:
    tag = f"authguard/ledger-api:ci-{tree[:12]}"
    if subprocess.run(["docker", "image", "inspect", tag], capture_output=True, check=False).returncode == 0:
        return tag
    for attempt in range(3):  # the build downloads Maven and dependencies; retry broken downloads
        if run(["docker", "build", "-q", "-f", "app/Dockerfile", "-t", tag, "."], work, log) == 0:
            return tag
    raise ScanError(f"docker build of {tag} failed; see {log}")


# ---------------------------------------------------------------- tests

def surefire_failures(work: Path) -> tuple[list[tuple[str, str, str]], int]:
    failures, count = [], 0
    for folder in ("surefire-reports", "failsafe-reports"):
        for report in sorted((work / "app/target" / folder).glob("TEST-*.xml")):
            for case in ET.parse(report).getroot().iter("testcase"):
                count += 1
                problem = case.find("failure")
                if problem is None:
                    problem = case.find("error")
                if problem is not None:
                    message = " ".join((problem.get("message") or problem.get("type") or "").split())
                    failures.append((case.get("classname", "?"), case.get("name", "?"), message[:300]))
    return failures, count


def scan_tests(work: Path, sha: str, ctx: dict, raw: Path) -> tuple[list[dict], dict]:
    log = log_path(f"tests-{sha[:12]}")
    log.write_text("", encoding="utf-8")
    findings, timings = [], {}
    steps = [("check-pins", "images.env", ["scripts/check-pins.sh"]),
             ("threat-model", "threat-model/threats.yaml", ["uv", "run", "--quiet", "threat-model/generate.py", "--check"]),
             ("ground-truth", "benchmark/ground-truth.yaml", ["uv", "run", "--quiet", "benchmark/ground_truth.py"])]
    for name, file, cmd in steps:
        start = time.monotonic()
        code = run(cmd, work, log)
        timings[name] = round(time.monotonic() - start, 1)
        if code != 0:
            findings.append(finding("tests", "make test", f"step-{name}", "high", f"{name} check failed (see the job log)",
                                    name, file=file))
    start = time.monotonic()
    code = run([*MVN, "-pl", "app", "-am", "verify", "-Dmaven.test.failure.ignore=true"], work, log)
    timings["maven_verify"] = round(time.monotonic() - start, 1)
    failures, count = surefire_failures(work)
    for cls, name, message in failures:
        test_file = "app/src/test/java/" + cls.replace(".", "/") + ".java"
        findings.append(finding("tests", "junit", "test-failure", "high", f"{cls.rsplit('.', 1)[-1]}.{name} failed: {message}",
                                f"{cls}.{name}", file=test_file if (work / test_file).is_file() else None, member=f"{cls}.{name}"))
    if code != 0 and not failures:
        findings.append(finding("tests", "maven", "build-failed", "high", "the Maven build failed before or outside the tests (see the job log)", "build"))
    for folder in ("surefire-reports", "failsafe-reports"):
        if (work / "app/target" / folder).is_dir():
            shutil.copytree(work / "app/target" / folder, raw / folder, dirs_exist_ok=True)
    return findings, {"timings_s": timings, "tests_run": count, "maven_exit": code}


# ---------------------------------------------------------------- authguard

ARCH_MEMBER = [re.compile(r"^(?:Method|Constructor|Field)\s+<([\w.$]+)\.([\w$<>]+)(?:\(|>)"),
               re.compile(r"^([\w.$]+)\.([\w$<>]+)\(")]


def archunit_member(message: str) -> str | None:
    for pattern in ARCH_MEMBER:
        m = pattern.match(message)
        if m:
            lam = re.match(r"lambda\$(\w+)\$\d+$", m.group(2))
            return f"{m.group(1)}.{lam.group(1) if lam else m.group(2)}"
    return None


def probe_owners(work: Path) -> set[str]:
    policy = yaml.safe_load((work / "authguard-testgen/policies/ledger-api.yaml").read_text(encoding="utf-8"))
    names = {n for v in (policy.get("unlisted", {}).get("path_values") or {}).values() for n in re.findall(r"\$\{(\w+)\}", str(v))}
    return {policy["resources"][n]["as"] for n in names if n in policy.get("resources", {})}


def handler_locations(work: Path, raw: Path) -> dict[str, tuple[str, int]]:
    """"METHOD /path" -> (file, line) of the controller method, from the source-generated OpenAPI document."""
    spec = raw / "openapi.json"
    if not spec.is_file():
        subprocess.run([sys.executable, str(ROOT / "benchmark/zap/openapi_from_source.py"), str(work / APP_JAVA), str(spec)],
                       check=True, capture_output=True)
    out = {}
    for path, ops in read_json(spec)["paths"].items():
        for method, op in ops.items():
            src = op.get("x-authguard-source")
            if src:
                out[f"{method.upper()} {path}"] = (APP_JAVA + src["file"], src["line"])
    return out


def scan_authguard(work: Path, sha: str, ctx: dict, raw: Path) -> tuple[list[dict], dict]:
    log = log_path(f"authguard-{sha[:12]}")
    log.write_text("", encoding="utf-8")
    common = [*MVN, "-Dauthguard.skipAppTests=true", "-Dmaven.test.failure.ignore=true"]
    timings, exits = {}, {}
    start = time.monotonic()
    exits["archunit"] = run([*common, "-pl", "authguard-rules", "-am", "verify"], work, log)
    timings["archunit"] = round(time.monotonic() - start, 1)
    start = time.monotonic()
    exits["semgrep_rules"] = run([str(work / "scripts/semgrep.sh"), "scan", "--config", "authguard-rules/semgrep", "--metrics=off",
                                  "--json", "--quiet", "app/src/main"], work, log, raw / "authguard-semgrep.json")
    timings["semgrep_rules"] = round(time.monotonic() - start, 1)
    start = time.monotonic()
    exits["authz"] = run([*common, "-pl", "authguard-testgen", "-am", "verify"], work, log)
    timings["authz"] = round(time.monotonic() - start, 1)
    for src, name in (("authguard-rules/target/authguard/archunit-violations.json", "authguard-archunit.json"),
                      ("authguard-testgen/target/authguard/authz-results.json", "authguard-authz.json")):
        if (work / src).is_file():
            shutil.copy(work / src, raw / name)
    missing = [n for n in ("authguard-archunit.json", "authguard-semgrep.json", "authguard-authz.json")
               if not (raw / n).is_file() or not (raw / n).stat().st_size]
    if missing:
        raise ScanError(f"AuthGuard produced no {', '.join(missing)}; see {log}")

    members = Members(work)
    findings = []
    for v in read_json(raw / "authguard-archunit.json")["violations"]:
        path = APP_JAVA + v["source_file"] if v.get("source_file") else None
        member = archunit_member(v["message"])
        message = re.sub(r"\s*\([\w$]+\.java:\d+\)", "", v["message"])
        findings.append(finding("authguard", "archunit", v["rule"], "high", f"{v['rule']}: {message}",
                                fingerprint_text(member, message), file=path, line=v.get("line"), member=member))
    for r in read_json(raw / "authguard-semgrep.json")["results"]:
        rule = r["extra"].get("metadata", {}).get("authguard_id", r["check_id"].rsplit(".", 1)[-1])
        line = r["start"]["line"]
        findings.append(finding("authguard", "authguard-semgrep", rule, "high", f"{rule}: {r['extra'].get('message', '').strip()}",
                                f"{r['path']}|{code_location(members, r['path'], line)}", file=r["path"], line=line,
                                member=members.at(r["path"], line)))
    owners = probe_owners(work)
    handlers = handler_locations(work, raw)
    for row in read_json(raw / "authguard-authz.json")["results"]:
        if row["passed"]:
            continue
        proven = (row["kind"] in ("policy", "unlisted_probe") and 200 <= row["status"] < 300
                  and row.get("expected") in ("deny", "unauthenticated")
                  and not (row["kind"] == "unlisted_probe" and row.get("persona") in owners))
        who = f" as {row['persona']}" if row.get("persona") else ""
        endpoint = row["endpoint"].split("?", 1)[0]
        file, line = handlers.get(endpoint, ("authguard-testgen/policies/ledger-api.yaml", None))
        findings.append(finding("authguard", "authguard-testgen", f"authz-{row['kind']}", "high",
                                f"{'proven access' if proven else 'policy drift'}: {row['endpoint']}{who}: {row['detail']}",
                                fingerprint_text(row["kind"], endpoint, row.get("case"), row.get("persona"), row.get("expected")),
                                file=file, line=line, endpoint=endpoint, proof="proven-access" if proven else "policy-drift"))
    return findings, {"timings_s": timings, "exits": exits}


def fingerprint_text(*parts: object) -> str:
    return "|".join("" if p is None else str(p) for p in parts)


# ---------------------------------------------------------------- semgrep

def prepare_semgrep(ctx: dict) -> None:
    path, digest, count = ruleset()
    ctx["ruleset"] = path
    ctx["version"]["ruleset_sha256"] = digest
    ctx["version"]["ruleset_rules"] = count


SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def scan_semgrep(work: Path, sha: str, ctx: dict, raw: Path) -> tuple[list[dict], dict]:
    log = log_path(f"semgrep-{sha[:12]}")
    log.write_text("", encoding="utf-8")
    local = work / ".ci" / "p-default.json"
    local.parent.mkdir(exist_ok=True)
    shutil.copy(ctx["ruleset"], local)
    start = time.monotonic()
    code = run([str(work / "scripts/semgrep.sh"), "scan", "--config", ".ci/p-default.json", "--metrics=off", "--json", "--quiet",
                *SEMGREP_TARGETS], work, log, raw / "semgrep-default.json")
    seconds = round(time.monotonic() - start, 1)
    report = read_json(raw / "semgrep-default.json") if (raw / "semgrep-default.json").stat().st_size else None
    if report is None or code not in (0, 1):
        raise ScanError(f"semgrep exited {code}; see {log}")
    members = Members(work)
    findings = []
    for r in report["results"]:
        rule = r["check_id"].rsplit(".", 1)[-1]
        line = r["start"]["line"]
        findings.append(finding("semgrep", "semgrep", rule, SEMGREP_SEVERITY.get(r["extra"].get("severity", ""), "low"),
                                f"{rule}: {r['extra'].get('message', '').strip()[:300]}",
                                f"{r['path']}|{code_location(members, r['path'], line)}", file=r["path"], line=line,
                                member=members.at(r["path"], line)))
    return findings, {"timings_s": {"scan": seconds}, "errors_reported": len(report.get("errors", []))}


# ---------------------------------------------------------------- trivy

def trivy(ctx: dict, mounts: list[tuple[Path, str, str]], args: list[str], log: Path) -> int:
    cmd = ["docker", "run", "--rm", "-v", f"{ctx['trivy_cache']}:/root/.cache/trivy"]
    for host, inside, mode in mounts:
        cmd += ["-v", f"{host}:{inside}:{mode}"]
    return run([*cmd, image("TRIVY_IMAGE"), *args], ROOT, log)


def prepare_trivy(ctx: dict) -> None:
    cache = Path(os.environ.get("TRIVY_CACHE_HOST_DIR") or cache_dir() / "trivy")
    cache.mkdir(parents=True, exist_ok=True)
    ctx["trivy_cache"] = cache
    log = log_path("trivy-db")
    log.write_text("", encoding="utf-8")
    docker_pull(image("TRIVY_IMAGE"))
    for flag in ("--download-db-only", "--download-java-db-only"):
        for attempt in range(3):
            if trivy(ctx, [], ["image", "--quiet", flag], log) == 0:
                break
            time.sleep(10)
        else:
            raise ScanError(f"trivy {flag} failed; see {log}")
    meta = cache / "db" / "metadata.json"
    if meta.is_file():
        ctx["version"]["trivy_db"] = json.loads(meta.read_text(encoding="utf-8")).get("UpdatedAt")


def trivy_maven_repo() -> Path:
    """The Maven repository Trivy reads. It must be under a folder Docker can mount: on the author's machine
    the Colima VM shares only the repo and the cache root (decisions D5), so it lives in the cache root."""
    return Path(os.environ.get("AUTHGUARD_TRIVY_M2") or cache_dir() / "m2-trivy")


def scan_trivy(work: Path, sha: str, ctx: dict, raw: Path) -> tuple[list[dict], dict]:
    log = log_path(f"trivy-{sha[:12]}")
    log.write_text("", encoding="utf-8")
    tree = git("rev-parse", f"{sha}^{{tree}}")
    out = work / ".ci"
    out.mkdir(exist_ok=True)
    os.chmod(out, 0o777)
    offline = ["--skip-db-update", "--skip-java-db-update", "--quiet"]  # the DBs were fetched once per run (prepare_trivy)
    timings = {}
    start = time.monotonic()
    # Maven resolves the commit's dependencies into the local repository; Trivy then reads that repository
    # read-only and sends no requests of its own (Maven Central rate-limits Trivy's per-POM lookups).
    repo = trivy_maven_repo()
    repo.mkdir(parents=True, exist_ok=True)
    maven_args = re.sub(r"-Dmaven\.repo\.local=\S+", "", os.environ.get("MAVEN_ARGS", "")).strip()
    env = {**os.environ, "MAVEN_ARGS": f"{maven_args} -Dmaven.repo.local={repo}".strip()}
    if run([*MVN, "-q", "-pl", "app", "-am", "dependency:resolve"], work, log, env=env) != 0:
        raise ScanError(f"mvn dependency:resolve failed; see {log}")
    source = [(work, "/src", "rw"), (repo, "/root/.m2/repository", "ro")]
    code = trivy(ctx, source, ["fs", *offline, "--offline-scan", "--scanners", "vuln", "--format", "json", "--output", "/src/.ci/fs.json",
                               "/src/app"], log)
    if code != 0:
        raise ScanError(f"trivy fs exited {code}; see {log}")
    trivy(ctx, source, ["fs", *offline, "--offline-scan", "--format", "cyclonedx", "--output", "/src/.ci/sbom-source.cdx.json", "/src/app"], log)
    timings["fs"] = round(time.monotonic() - start, 1)
    start = time.monotonic()
    tag = build_image(work, tree, log)
    timings["image_build"] = round(time.monotonic() - start, 1)
    start = time.monotonic()
    tar = out / "image.tar"
    if run(["docker", "save", "-o", str(tar), tag], work, log) != 0:
        raise ScanError(f"docker save {tag} failed; see {log}")
    os.chmod(tar, 0o644)
    code = trivy(ctx, [(out, "/out", "rw")], ["image", *offline, "--scanners", "vuln", "--format", "json", "--output", "/out/image.json",
                                              "--input", "/out/image.tar"], log)
    if code != 0:
        raise ScanError(f"trivy image exited {code}; see {log}")
    trivy(ctx, [(out, "/out", "rw")], ["image", *offline, "--format", "cyclonedx", "--output", "/out/sbom-image.cdx.json",
                                       "--input", "/out/image.tar"], log)
    tar.unlink(missing_ok=True)
    timings["image_scan"] = round(time.monotonic() - start, 1)
    for name in ("fs.json", "image.json", "sbom-source.cdx.json", "sbom-image.cdx.json"):
        if (out / name).is_file():
            shutil.copy(out / name, raw / (name if name.startswith("sbom") else f"trivy-{name}"))

    findings, seen = [], set()
    for kind, report in (("source", "trivy-fs.json"), ("image", "trivy-image.json")):
        for result in read_json(raw / report).get("Results", []):
            target = result.get("Target", "")
            file = f"app/{target}" if kind == "source" else "app/Dockerfile"
            for v in result.get("Vulnerabilities") or []:
                key = (kind, result.get("Type"), v["PkgName"], v["VulnerabilityID"], target if kind == "source" else "")
                if key in seen:
                    continue
                seen.add(key)
                fixed = f", fixed in {v['FixedVersion']}" if v.get("FixedVersion") else ""
                line = next((loc.get("StartLine") for loc in v.get("Locations") or [] if loc.get("StartLine")), None) if kind == "source" else None
                findings.append(finding("trivy", f"trivy-{kind}", v["VulnerabilityID"], v.get("Severity", "UNKNOWN").lower()
                                        if v.get("Severity", "").lower() in ("critical", "high", "medium", "low") else "info",
                                        f"{v['VulnerabilityID']} in {v['PkgName']} {v.get('InstalledVersion', '')}{fixed} ({kind}: {target})",
                                        fingerprint_text(*key), file=file, line=line, package=v["PkgName"]))
    return findings, {"timings_s": timings, "image": tag}


# ---------------------------------------------------------------- gitleaks

def scan_gitleaks(head: str, base: str | None, ctx: dict, raw: Path) -> tuple[list[dict], dict]:
    """Secrets in the commits base..head (the whole history of head without a base), with head's config."""
    log = log_path(f"gitleaks-{head[:12]}")
    log.write_text("", encoding="utf-8")
    tmp = cache_dir() / "ci-tmp" / f"gitleaks-{head[:12]}"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    os.chmod(tmp, 0o777)
    config = tmp / "gitleaks.toml"
    shown = subprocess.run(["git", "-C", str(ROOT), "show", f"{head}:.gitleaks.toml"], capture_output=True, text=True, check=False)
    config.write_text(shown.stdout if shown.returncode == 0 else "[extend]\nuseDefault = true\n", encoding="utf-8")
    log_opts = f"{base}..{head}" if base else head
    root = str(ROOT)
    start = time.monotonic()
    code = run(["docker", "run", "--rm", "--network", "none", "-v", f"{root}:{root}:ro", "-v", f"{tmp}:/report:rw", "-w", root,
                "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*",
                image("GITLEAKS_IMAGE"), "git", "--no-banner", "--exit-code", "0", "--config", "/report/gitleaks.toml",
                "--log-opts", log_opts, "--report-format", "json", "--report-path", "/report/gitleaks.json", "."], ROOT, log)
    seconds = round(time.monotonic() - start, 1)
    report = tmp / "gitleaks.json"
    if code != 0 or not report.is_file():
        raise ScanError(f"gitleaks exited {code}; see {log}")
    findings = []
    for r in read_json(report) or []:
        # The raw report holds the matched secret; only its hash leaves this function.
        findings.append(finding("gitleaks", "gitleaks", r["RuleID"], "high",
                                f"{r['RuleID']}: {r.get('Description', '')} in {r['File']} (commit {r['Commit'][:12]})",
                                fingerprint_text(r["File"], secret_hash(r.get("Secret") or r.get("Match") or "")),
                                file=r["File"], line=r.get("StartLine"), commit=r["Commit"]))
    shutil.rmtree(tmp, ignore_errors=True)
    write_json(raw / "gitleaks-redacted.json", [{k: v for k, v in f.items()} for f in findings])
    return findings, {"timings_s": {"scan": seconds}, "range": log_opts}


# ---------------------------------------------------------------- checkov

def scan_checkov(work: Path, sha: str, ctx: dict, raw: Path) -> tuple[list[dict], dict]:
    log = log_path(f"checkov-{sha[:12]}")
    log.write_text("", encoding="utf-8")
    findings, timings = [], {}
    for name, args in (("terraform", ["-d", "infra/terraform", "--framework", "terraform"]),
                       ("dockerfile", ["-f", "app/Dockerfile", "--framework", "dockerfile"])):
        out = raw / f"checkov-{name}.json"
        start = time.monotonic()
        code = run(["docker", "run", "--rm", "--network", "none", "-v", f"{work}:/src:ro", "-w", "/src", image("CHECKOV_IMAGE"),
                    *args, "-o", "json", "--soft-fail", "--skip-download", "--compact"], work, log, out)
        timings[name] = round(time.monotonic() - start, 1)
        if code != 0 or not out.stat().st_size:
            raise ScanError(f"checkov {name} exited {code}; see {log}")
        reports = read_json(out)
        for report in reports if isinstance(reports, list) else [reports]:
            for c in (report.get("results") or {}).get("failed_checks", []):
                file = "infra/terraform/" + c["file_path"].lstrip("/") if name == "terraform" else "app/Dockerfile"
                line = (c.get("file_line_range") or [None])[0]
                findings.append(finding("checkov", "checkov", c["check_id"], "high",
                                        f"{c['check_id']}: {c.get('check_name', '')} ({c.get('resource', '')})",
                                        fingerprint_text(file, c.get("resource")), file=file, line=line))
    return findings, {"timings_s": timings}


# ---------------------------------------------------------------- zap

def in_app_namespace(container: str, code: str) -> subprocess.CompletedProcess:
    """Python in the pinned ZAP image, inside the app container's network namespace (localhost only)."""
    return subprocess.run(["docker", "run", "--rm", "--network", f"container:{container}", image("ZAP_IMAGE"), "python3", "-c", code],
                          capture_output=True, text=True, check=False)


def wait_healthy(container: str, timeout_s: int = 300) -> bool:
    code = ("import urllib.request,time\n"
            f"end=time.time()+{timeout_s}\n"
            "while time.time()<end:\n"
            "    try:\n"
            f"        b=urllib.request.urlopen('{ZAP_TARGET}/actuator/health',timeout=3).read()\n"
            "        if b'\"UP\"' in b: raise SystemExit(0)\n"
            "    except OSError: pass\n"
            "    time.sleep(2)\n"
            "raise SystemExit(1)\n")
    return in_app_namespace(container, code).returncode == 0


def login(container: str, username: str, password: str) -> str:
    code = ("import urllib.request,json\n"
            f"r=urllib.request.Request('{ZAP_TARGET}/auth/login',data=json.dumps({{'username':'{username}','password':'{password}'}}).encode(),"
            "headers={'Content-Type':'application/json'})\n"
            "print(json.loads(urllib.request.urlopen(r,timeout=10).read())['access_token'])\n")
    result = in_app_namespace(container, code)
    if result.returncode != 0:
        raise ScanError(f"login as {username} failed: {result.stderr.strip()[-300:]}")
    return result.stdout.strip()


def template_regex(path: str) -> re.Pattern:
    parts = [("[^/]+" if re.fullmatch(r"\{[^}/]+\}", p) else re.escape(p)) for p in path.strip("/").split("/")]
    return re.compile("^/" + "/".join(parts) + "/?$")


ZAP_SEVERITY = {3: "high", 2: "medium", 1: "low", 0: "info"}


def scan_zap(work: Path, sha: str, ctx: dict, raw: Path) -> tuple[list[dict], dict]:
    if urlparse(ZAP_TARGET).hostname != "localhost":
        raise ScanError("ZAP may only target localhost")
    log = log_path(f"zap-{sha[:12]}")
    log.write_text("", encoding="utf-8")
    tree = git("rev-parse", f"{sha}^{{tree}}")
    docker_pull(image("ZAP_IMAGE"))
    # ZAP's work folder must be one Docker can mount (the cache root, decisions D5); reports are copied out after.
    zap_dir = cache_dir() / "ci-tmp" / f"zap-{tree[:12]}"
    shutil.rmtree(zap_dir, ignore_errors=True)
    zap_dir.mkdir(parents=True)
    os.chmod(zap_dir, 0o777)  # ZAP writes as its own user inside the container
    subprocess.run([sys.executable, str(ROOT / "benchmark/zap/openapi_from_source.py"), str(work / APP_JAVA), str(zap_dir / "openapi.json")],
                   check=True, capture_output=True)
    timings, exits = {}, {}
    start = time.monotonic()
    tag = build_image(work, tree, log)
    timings["image_build"] = round(time.monotonic() - start, 1)
    project = f"authguard-ci-{tree[:12]}"
    env = {**os.environ, "AUTHGUARD_CI_IMAGE": tag}
    compose = ["docker", "compose", "-p", project, "-f", "compose.yaml", "-f", str(ROOT / "ci/compose.ci.yaml")]
    try:
        start = time.monotonic()
        exits["stack_up"] = run([*compose, "up", "-d", "--no-build"], work, log, env=env)
        container = subprocess.run([*compose, "ps", "-q", "ledger-api"], cwd=work, env=env, capture_output=True, text=True, check=False).stdout.strip()
        if exits["stack_up"] != 0 or not container or not wait_healthy(container):
            subprocess.run([*compose, "logs", "--no-color", "ledger-api"], cwd=work, env=env, stdout=log.open("a"), stderr=subprocess.STDOUT, check=False)
            raise ScanError(f"the stack did not start; see {log}")
        timings["stack_start"] = round(time.monotonic() - start, 1)
        # The token reaches the container through the environment, never the command line, so no log holds it.
        zap_env = {**env, "ZAP_AUTH_HEADER_VALUE": f"Bearer {login(container, 'alice', 'alice-dev-password')}"}
        zap = ["docker", "run", "--rm", "--network", f"container:{container}", "-v", f"{zap_dir}:/zap/wrk:rw",
               "-e", "ZAP_AUTH_HEADER=Authorization", "-e", "ZAP_AUTH_HEADER_VALUE", image("ZAP_IMAGE")]
        for name, args in (("baseline", ["zap-baseline.py", "-t", ZAP_TARGET, "-J", "baseline.json", "-I"]),
                           ("api", ["zap-api-scan.py", "-t", "/zap/wrk/openapi.json", "-f", "openapi", "-J", "api.json", "-I"])):
            start = time.monotonic()
            exits[name] = run([*zap, *args], work, log, env=zap_env)
            timings[name] = round(time.monotonic() - start, 1)
    finally:
        subprocess.run([*compose, "down", "-v"], cwd=work, env=env, capture_output=True, check=False)
    missing = [n for n in ("baseline.json", "api.json") if not (zap_dir / n).is_file()]
    if missing:
        raise ScanError(f"ZAP wrote no {', '.join(missing)}; see {log}")
    shutil.copytree(zap_dir, raw / "zap", dirs_exist_ok=True)
    shutil.rmtree(zap_dir, ignore_errors=True)
    zap_dir = raw / "zap"

    spec = read_json(zap_dir / "openapi.json")["paths"]
    templates = sorted(spec, key=lambda p: p.count("{"))
    findings, seen = [], set()
    for report in ("baseline.json", "api.json"):
        sites = read_json(zap_dir / report).get("site", [])
        for site in sites if isinstance(sites, list) else [sites]:
            for alert in site.get("alerts", []):
                risk = int(alert.get("riskcode", 0))
                for inst in alert.get("instances", []):
                    method = inst.get("method", "GET").upper()
                    raw_path = re.sub(r"^https?://[^/]+", "", inst.get("uri", "")).split("?", 1)[0] or "/"
                    tpl = next((t for t in templates if template_regex(t).match(raw_path)), raw_path)
                    key = (alert["pluginid"], method, tpl)
                    if key in seen:
                        continue
                    seen.add(key)
                    src = (spec.get(tpl, {}).get(method.lower()) or {}).get("x-authguard-source")
                    findings.append(finding("zap", "zap", f"zap-{alert['pluginid']}", ZAP_SEVERITY.get(risk, "info"),
                                            f"{alert.get('alert') or alert.get('name')}: {method} {tpl}",
                                            fingerprint_text(method, tpl), file=APP_JAVA + src["file"] if src else None,
                                            line=src["line"] if src else None, endpoint=f"{method} {tpl}"))
    return findings, {"timings_s": timings, "exits": exits, "authenticated_as": "alice (USER)", "image": tag}


# ---------------------------------------------------------------- driver

SCANNERS = {"tests": scan_tests, "authguard": scan_authguard, "semgrep": scan_semgrep, "trivy": scan_trivy,
            "checkov": scan_checkov, "zap": scan_zap}
PREPARE = {"semgrep": prepare_semgrep, "trivy": prepare_trivy}


def scanner_version(suite: str, ctx: dict) -> str:
    h = hashlib.sha256(suite.encode())
    for name in SCANNER_FILES:
        h.update((ROOT / name).read_bytes())
    h.update(json.dumps(ctx["version"], sort_keys=True).encode())
    return h.hexdigest()[:16]


def scan_side(suite: str, sha: str, ctx: dict, raw: Path, use_cache: bool, base: str | None = None) -> dict:
    tree = git("rev-parse", f"{sha}^{{tree}}")
    key = f"{tree}-{base}" if suite == "gitleaks" else tree
    cached = cache_dir() / "ci-scan" / suite / f"{scanner_version(suite, ctx)}-{key}.json"
    if use_cache and cached.is_file():
        print(f"  {suite} @ {sha[:12]}: cached", flush=True)
        side = read_json(cached)
        side["sha"] = sha
        side["from_cache"] = True
        return side
    print(f"  {suite} @ {sha[:12]}: scanning", flush=True)
    raw.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    if suite == "gitleaks":
        findings, info = scan_gitleaks(sha, base, ctx, raw)
    else:
        work = prepare_worktree(f"ci-{suite}-{sha[:12]}", sha)
        try:
            findings, info = SCANNERS[suite](work, sha, ctx, raw)
        finally:
            subprocess.run(["git", "-C", str(ROOT), "worktree", "remove", "--force", str(work)], check=False, capture_output=True)
            shutil.rmtree(work, ignore_errors=True)
    side = {"sha": sha, "tree": tree, "findings": findings, "info": info, "seconds": round(time.monotonic() - start, 1)}
    if use_cache:
        write_json(cached, side)
    return side


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--suite", required=True, choices=SUITES)
    parser.add_argument("--head", required=True)
    parser.add_argument("--base", default="", help="base commit; empty for none")
    parser.add_argument("--out", default="ci-out")
    parser.add_argument("--cache", action="store_true")
    args = parser.parse_args()

    suite, policy = args.suite, POLICY[args.suite]
    out = Path(args.out) / suite
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    head = resolve(args.head)
    base = resolve(args.base) if args.base else None
    started = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    start = time.monotonic()
    ctx: dict = {"version": {}}
    result: dict = {"suite": suite, "policy": policy, "started_at": started, "head": None, "base": None, "status": "ok"}
    try:
        if suite in PREPARE:
            PREPARE[suite](ctx)
        result["scanner"] = {"version": scanner_version(suite, ctx), **ctx["version"]}
        result["head"] = scan_side(suite, head, ctx, out / "raw", args.cache, base)
        result["stale_acceptances"] = apply_accepted(suite, result["head"]["findings"])
        if suite == "gitleaks":
            result["base"] = {"sha": base, "findings": [], "note": "gitleaks scans only the commits base..head"} if base else None
        elif base and any(is_blocking_class(f, policy) for f in result["head"]["findings"]):
            result["base"] = scan_side(suite, base, ctx, out / "raw-base", args.cache)
            apply_accepted(suite, result["base"]["findings"])
        elif base:
            result["base"] = {"sha": base, "skipped": "the head has no finding of the blocking class", "findings": []}
    except (ScanError, subprocess.SubprocessError, OSError, ValueError, KeyError, json.JSONDecodeError) as e:
        result["status"] = "error"
        result["error"] = f"{type(e).__name__}: {e}"
    result["seconds"] = round(time.monotonic() - start, 1)
    result["blocking"] = blocking(result) if result["status"] == "ok" else []
    write_json(out / "result.json", result)
    write_json(out / f"{suite}.sarif", sarif(suite, result["head"]["findings"] if result["head"] else [], result.get("scanner", {}).get("version", "")))
    if result["status"] == "error":
        print(f"{suite}: ERROR {result['error']}", file=sys.stderr)
        return 2
    n_head = len(result["head"]["findings"])
    accepted = sum(1 for f in result["head"]["findings"] if f.get("accepted"))
    print(f"{suite}: {n_head} finding(s) at head {head[:12]} ({accepted} accepted), {len(result['blocking'])} blocking ({policy}), {result['seconds']} s")
    for entry in result.get("stale_acceptances", []):
        print(f"  STALE acceptance (matches nothing; remove it from ci/accepted-findings.yaml): {entry['fingerprint']}")
    for f in result["blocking"][:20]:
        print(f"  BLOCKS  [{f['severity']}] {f['title'][:160]}")
    return 1 if result["blocking"] else 0


if __name__ == "__main__":
    sys.exit(main())
