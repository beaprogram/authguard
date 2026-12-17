# AuthGuard

Security architecture checks for a Spring Boot service, focused on broken access control (OWASP Top 10 A01). AuthGuard enforces security rules as code (ArchUnit plus custom Semgrep rules), generates authorization tests for every endpoint (user A, user B, admin, anonymous), and is benchmarked against off-the-shelf scanners on a branch with deliberately planted flaws.

> Status: Phase 0 (skeleton). Results: TBD. Nothing in this repo is measured yet.

## Layout

| Path | Purpose |
|------|---------|
| `app/` | ledger-api, the Spring Boot target service |
| `authguard-rules/` | ArchUnit rules and custom Semgrep rules |
| `authguard-testgen/` | Per-endpoint authorization test generator |
| `benchmark/` | Ground truth, scoring scripts, raw results |
| `infra/terraform/` | Small IaC sample for the IaC scanner |
| `threat-model/` | STRIDE model (Threat Dragon JSON plus markdown) |
| `.github/workflows/` | CI pipeline and merge gate |
| `docs/` | Write-up and diagrams |

## Requirements

- JDK 25 (the build enforces this)
- Docker (for PostgreSQL, Testcontainers and the scanners)
- GNU Make, Python 3.12 or newer

Maven does not need to be installed: `./mvnw` downloads the pinned version.

## Build

```sh
make test
```

## Safety

The `vulnerable` branch contains intentionally insecure code for benchmarking. It must never be deployed anywhere reachable from the internet. Any credentials found on that branch are fake and are listed in `benchmark/ground-truth.yaml`.
