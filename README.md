# AuthGuard

Security architecture checks for a Spring Boot service, focused on broken access control (OWASP Top 10 A01). AuthGuard enforces security rules as code (ArchUnit plus custom Semgrep rules), generates authorization tests for every endpoint (user A, user B, admin, anonymous), and is benchmarked against off-the-shelf scanners on a branch with deliberately planted flaws.

> Status: Phase 4 (generated authorization tests). Benchmark results: TBD. No third-party scanner has been run yet.

## Layout

| Path | Purpose |
|------|---------|
| `app/` | ledger-api, the Spring Boot target service |
| `authguard-rules/` | [AuthGuard rules](authguard-rules/README.md): ArchUnit rules and custom Semgrep rules |
| `authguard-testgen/` | [Authorization test generator](authguard-testgen/README.md): policy-driven checks for every endpoint and persona |
| `benchmark/` | Ground truth, scoring scripts, raw results (Phases 2 and 5) |
| `infra/terraform/` | Small IaC sample for the IaC scanner. Validated, never applied |
| `threat-model/` | STRIDE model: Threat Dragon JSON plus [markdown summary](threat-model/threats.md) |
| `.github/workflows/` | CI pipeline and merge gate (Phase 6) |
| `docs/` | [Decision records](docs/decisions.md), write-up |

## ledger-api

Users own accounts; accounts hold ledger transactions. Roles: `USER` and `ADMIN`. JWT bearer tokens (RS256), Spring Boot 4.2.1, Java 25, PostgreSQL 18.

| Method | Path | Who |
|--------|------|-----|
| POST | `/auth/login` | Anyone. **dev and test profiles only** |
| GET, PATCH | `/api/me` | Authenticated user (own profile; only `displayName` is writable) |
| GET, POST | `/api/accounts` | Authenticated user (own accounts) |
| GET | `/api/accounts/{id}` | Owner only (others get 404) |
| GET, POST | `/api/accounts/{id}/transactions` | Owner only |
| GET | `/api/transactions?accountId=` | Own transactions; the filter is ownership-checked |
| GET | `/api/transactions/search?q=` | Own transactions |
| POST | `/api/transfers` | From an owned account to any account in the same currency |
| GET | `/api/admin/users`, `/api/admin/accounts` | ADMIN |
| PATCH | `/api/admin/users/{id}/role` | ADMIN (not on themselves) |
| GET | `/actuator/health` | Anyone (status only) |

Authorization design: [docs/decisions.md, D7](docs/decisions.md).

## Threat model summary

STRIDE threats across the API, the dev token issuer, PostgreSQL, the statements bucket and the build pipeline. Each is mitigated by a named control or accepted with a written reason. All counts and coverage figures are computed by `threat-model/generate.py` and published in [threat-model/threats.md](threat-model/threats.md); none are typed by hand.

## Planted flaws (benchmark target)

The `vulnerable` branch is `main` plus one commit per planted flaw, mostly broken access control, each tagged with a CWE and an OWASP Top 10 2021 category in [benchmark/ground-truth.yaml](benchmark/ground-truth.yaml). Every flaw has an exploit test that passes on `main` and fails on `vulnerable`; `make exploits` runs both branches and writes [benchmark/results/exploit-verification.md](benchmark/results/exploit-verification.md). Branch model and rules: [docs/decisions.md, D12](docs/decisions.md).

## AuthGuard rules

Architecture rules for access control, as code: every endpoint declares its authorization, controllers never touch repositories, JWT validation lives in one class with public keys only, owned data is loaded through `OwnershipGuard`, and privileged fields are bound only by admin endpoints (ArchUnit). Custom Semgrep rules cover what bytecode does not show: SQL built by concatenation, roles read from request headers, hard-coded JWT secrets, missing audience checks and stack traces in responses. Catalog and known limits: [authguard-rules/README.md](authguard-rules/README.md). `make rules-verify` checks that `main` is clean and `vulnerable` fails, and writes [benchmark/results/rules-verification.md](benchmark/results/rules-verification.md).

## Generated authorization tests

`authguard-testgen` reads the endpoints ledger-api actually routes (Spring's `RequestMappingHandlerMapping`), takes the expected outcome for user A, user B, admin and anonymous from [one YAML policy](authguard-testgen/policies/ledger-api.yaml), and runs every combination as an HTTP request against the app on localhost. Endpoints missing from the policy fail the build. Design: [docs/decisions.md, D16](docs/decisions.md); format and limits: [authguard-testgen/README.md](authguard-testgen/README.md). `make authz-verify` checks that every generated check passes on `main`, maps the failures on `vulnerable` to the planted flaws, and writes [benchmark/results/authz-verification.md](benchmark/results/authz-verification.md).

## Changes after the freeze

AuthGuard (`authguard-rules/`, `authguard-testgen/`) was frozen at the end of Phase 4 with the local tag `authguard-freeze` (decisions D15). Any later change needs the user's approval and is listed here.

| Date | Change | Kind | Approved |
|---|---|---|---|
| 2026-12-22 | User contact email (V2 migration, entity field, `/api/me` and admin user list), so holdout flaw H-05 has something to leak | App change in ledger-api, not a rule, policy or generator change | Yes, by the user (D15 amendment) |

## Requirements

- JDK 25 (the build enforces this)
- Docker with Compose (PostgreSQL, Testcontainers, the scanners)
- GNU Make, [uv](https://docs.astral.sh/uv/) (Python tooling), Terraform 1.14+ (only for `make iac-validate`)

Maven does not need to be installed: `./mvnw` downloads the pinned version.

## Run it

```sh
make test          # pins, threat model, ground truth, unit and integration tests, AuthGuard rules and generated authorization checks
make rules         # AuthGuard rules only (ArchUnit + Semgrep) on this checkout
make authz         # generated authorization checks only, on this checkout
make up            # PostgreSQL + ledger-api (dev profile) on http://127.0.0.1:8080
make down          # stop the stack
make iac-validate  # terraform fmt, init and validate (no plan, no apply, no AWS account needed)
make exploits      # exploit tests on main and vulnerable, writes benchmark/results/exploit-verification.*
make rules-verify  # AuthGuard rules on main and vulnerable, writes benchmark/results/rules-verification.*
make authz-verify  # generated authorization checks on main and vulnerable, writes benchmark/results/authz-verification.*
make help          # all targets
```

Demo users exist only in the dev profile (local stack): `alice` / `alice-dev-password`, `bob` / `bob-dev-password` (USER), `admin` / `admin-dev-password` (ADMIN). These are documented local demo credentials, not secrets.

```sh
curl -s -X POST http://127.0.0.1:8080/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice-dev-password"}'
```

## Safety

- Everything runs on localhost. Compose binds ports to `127.0.0.1` only.
- The `vulnerable` branch (Phase 2) contains intentionally insecure code for benchmarking. It must never be deployed anywhere reachable from the internet. Any credentials found on that branch are fake and are listed in `benchmark/ground-truth.yaml`.
- `infra/terraform` is never applied from this repo.
