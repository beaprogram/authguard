# Decisions

Short architecture decision records. Newest at the bottom. Each entry says what was decided, why, and what it costs.

## D1. Build tool: Maven multi-module (2026-12-17)

**Decision.** One Maven reactor with `app` (ledger-api), `authguard-rules` and `authguard-testgen`. Maven is pinned with the wrapper (`./mvnw`, Maven 3.9.12). The enforcer plugin requires JDK 25 or newer.

**Why.** Reactor builds are simple and predictable, CycloneDX/Trivy/Semgrep integrations are most mature for `pom.xml`, and it is the common choice in Spring Security codebases reviewers will recognise.

**Consequence.** ledger-api publishes its runnable jar with the `exec` classifier. Without that, Spring Boot's repackage step moves classes into `BOOT-INF/classes/` and ArchUnit imports zero classes, so every rule would pass vacuously. `ArchUnitToolchainSmokeTest` guards against this.

## D2. Spring Boot 4.2.1 instead of 3.x (2026-12-17)

**Decision.** Use Spring Boot 4.2.1 (Spring Framework 7.1.1, Spring Security 7.2.1, JUnit 6.1.3, Testcontainers 2.0.5, Jackson 3.1.9), on Java 25 LTS.

**Why.** The original plan said Spring Boot 3. The last 3.x release is 3.5.16 (2026-06-25), and open source support for the 3.5 line ended on 2026-06-30. A security project on an unsupported framework would accumulate CVEs that SCA tools report on `main`, which defeats the "zero open High/Critical on main" goal. Boot 4.2.0 was released 2026-11-19 and 4.2.1 on 2026-12-17.

**Cost.** Boot 4 renamed starters (`spring-boot-starter-web` is now `spring-boot-starter-webmvc`), moved to Jackson 3 and Testcontainers 2, and modularised test slices. Switching before Phase 1 kept this cost close to zero.

## D3. Mockito loaded as a Java agent in tests (2026-12-17)

**Decision.** Surefire runs tests with `-javaagent:${org.mockito:mockito-core:jar} -Xshare:off`. The jar path comes from `maven-dependency-plugin:properties`. Both are configured once in the root `pom.xml`.

**Why.** On JDK 21 and newer, attaching an agent at runtime prints a warning, and a future JDK will refuse it. Mockito's documentation recommends loading it as an agent at JVM start. `-Xshare:off` removes the class data sharing warning that appears because the agent appends to the boot classpath.

**Cost.** Slightly slower test JVM startup without class data sharing.

## D4. Security scanners run as pinned Docker images (2026-12-17)

**Decision.** Semgrep, Trivy, Gitleaks, Checkov and OWASP ZAP are never installed on the host. They run as Docker images pinned by tag and digest. The pins live in [`images.env`](../images.env), which the Makefile, Docker Compose and CI all read.

**Why.** The same digest runs locally and in CI, so benchmark numbers are reproducible and a fresh clone needs only Docker, a JDK and Make. A tag alone can be re-pushed; a digest cannot.

| Tool | Image | Tag | Digest (index) |
|------|-------|-----|----------------|
| Semgrep | `semgrep/semgrep` | 1.190.0 | `sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402` |
| Trivy | `aquasec/trivy` | 0.77.0 | `sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36` |
| Gitleaks | `zricethezav/gitleaks` | v8.30.1 | `sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` |
| Checkov | `bridgecrew/checkov` | 3.4.15 | `sha256:acd111fb24e3d81856817aa2fbd113f39f0d40fcc895fb7670e5421731a053bc` |
| OWASP ZAP | `zaproxy/zap-stable` | 2.17.1 | `sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` |
| PostgreSQL | `postgres` | 18.7-alpine | `sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5` |
| JRE (app image) | `eclipse-temurin` | 25-jre-noble | `sha256:4d4dcd22a86e89648ddee73ca484ae307df38d26c33a7475fe0b0458d2da2c0e` |

Digests were read from the Docker Hub API on 2026-12-17. Gitleaks v8.30.1 is the latest upstream release (2026-03-21), confirmed against the GitHub releases API.

**Cost.** Pins go stale. Updating them is a deliberate change: edit `images.env`, update this table, rerun `make bench`.

## D5. Local Docker runtime: dedicated Colima profile (2026-12-17)

**Decision.** A Colima profile named `authguard` (4 CPUs, 8 GiB RAM, 60 GiB sparse disk, vz with virtiofs) with two writable mounts: the repo folder and the cache root from D6. The Docker context `colima-authguard` is the active one. Always manage it through `scripts/colima.sh start|stop|status` (or `make colima-start|colima-stop|colima-status`), never with a bare `colima` command, because the profile lives under a non-default `COLIMA_HOME` (D6).

**Verified (2026-12-17).** Colima 0.10.3. `docker info` reports: Docker Engine 29.5.2, 4 CPUs, 8308293632 bytes of memory, Ubuntu 24.04.4 LTS, aarch64, Docker root `/var/lib/docker` inside the VM, whose disk lives under `/Volumes/PortableSSD/.colima`. Docker socket: `/Volumes/PortableSSD/.colima/authguard/docker.sock`. `docker context show` returns `colima-authguard`. `docker run --rm hello-world` succeeds (arm64v8 image). Mount check with the pinned Postgres image: a container reads the repo through a `:ro` mount and is refused when it writes there, writes into the cache root, and the written file appears on the host owned by the macOS user (virtiofs maps ownership), so scanner output needs no `sudo` to clean up.

**Status.** Confirmed.

**Why.** Postgres, the app, ZAP and Testcontainers run at the same time, which needs more than Colima's 2 GiB default. A separate profile keeps this project isolated from other local projects. The repo lives on an external volume, which Colima does not mount by default, so it is mounted explicitly for Compose bind mounts.

## D6. All local state for this project lives on the external SSD (2026-12-17)

**Decision.** Nothing this project downloads or builds goes to the internal drive. `scripts/env.sh` is the single place that sets storage locations; every Makefile target and `scripts/colima.sh` source it. No machine-specific path appears in any tracked config file: `env.sh` sets SSD paths only through environment variables, and only when the SSD is present.

| What | Location on the author's machine | Set by |
|------|----------------------------------|--------|
| Colima VM disk, Lima state, Docker images and volumes | `/Volumes/PortableSSD/.colima` | `COLIMA_HOME` in `scripts/env.sh` |
| Colima download cache (VM base image) | `/Volumes/PortableSSD/.cache/authguard/colima` | `COLIMA_CACHE_HOME` |
| Maven local repository | `/Volumes/PortableSSD/.m2/repository` | `MAVEN_ARGS="-Dmaven.repo.local=..."` (read by the `mvn` launcher, Maven 3.9+) |
| Maven wrapper distribution | `/Volumes/PortableSSD/.m2/wrapper` | `MAVEN_USER_HOME` |
| uv and pip caches, uv-managed Pythons | `/Volumes/PortableSSD/.cache/authguard/{uv,uv-python,pip}` | `UV_CACHE_DIR`, `UV_PYTHON_INSTALL_DIR`, `PIP_CACHE_DIR` |
| Trivy DB, Semgrep and ZAP state | `/Volumes/PortableSSD/.cache/authguard/{trivy,semgrep,zap}`, bind-mounted into the scanner containers | `TRIVY_CACHE_HOST_DIR`, `SEMGREP_CACHE_HOST_DIR`, `ZAP_HOME_HOST_DIR` |
| Python virtualenv for `benchmark/` | `benchmark/.venv` in the repo (gitignored) | uv default |

Other Colima profiles keep using `~/.colima`; only this project sets `COLIMA_HOME`. `COLIMA_CACHE_HOME` matters: without it Colima stores its roughly 330 MB VM image download in `~/Library/Caches/colima` even when `COLIMA_HOME` points elsewhere.

**Rejected alternative: `.mvn/maven.config`.** An earlier version set the repository there. That file is tracked, and CI and fresh clones run `./mvnw` directly, so every machine without the SSD would have tried to write to `/Volumes/PortableSSD`. It was removed before the first commit that would have contained it.

**Portability.** When `/Volumes/PortableSSD` does not exist (CI, a reviewer's laptop), `scripts/env.sh` sets no Maven or Colima variables, so both tools use their own defaults, and tool caches go to `./.cache` inside the repo, which is gitignored. Sourcing `env.sh` twice does not duplicate the `MAVEN_ARGS` entry, and any `MAVEN_ARGS` the user already set is kept.

**Verified (2026-12-17).**
- On the author's machine, `make test` with `-X` logs `Using local repository at /Volumes/PortableSSD/.m2/repository`, passes, and creates zero new files under `~/.m2`. A clean build populated `/Volumes/PortableSSD/.m2/repository` (92 MB) and `/Volumes/PortableSSD/.m2/wrapper` (10 MB).
- Fresh-clone simulation: a copy of the repo run with an empty environment (`env -i`, so no `MAVEN_ARGS` or `MAVEN_USER_HOME`) and a new empty `HOME`. `./mvnw -v` exits 0 after the wrapper downloads Maven 3.9.12 into that `HOME`, and Maven resolves the local repository to the default `~/.m2/repository`.

**Cost.**
- Running `./mvnw` directly (not through `make`) on this machine uses the default `~/.m2` on the internal drive, because the SSD paths live only in the environment. Use `make`, or run `. scripts/env.sh` in the shell first.
- Maven derives `~` from the Java `user.home` property, which macOS takes from the user database rather than `$HOME`. Changing `$HOME` alone does not move the Maven repository.
- Docker's context metadata (a few KB in `~/.docker/contexts`) stays on the internal drive; the Docker CLI has no per-project setting for it.
- If the SSD is ejected while the VM runs, the VM loses its disk. Stop it first with `make colima-stop`.

## D7. Authorization design for ledger-api (2026-12-17)

**Decision.**
- Role checks in three independent layers: URL rules in `SecurityConfig` (`/api/admin/**` needs ADMIN, `/api/**` needs authentication, everything else is denied), `@PreAuthorize` or `@PermitAll` on every controller method, and `@PreAuthorize` on admin service methods.
- Object ownership in one component, `OwnershipGuard`. Service code that loads an account by an id from the request goes through it.
- An account that exists but belongs to someone else returns **404**, exactly like an account that does not exist. A 403 would confirm the id exists.
- All JWT decoding and validation lives in `JwtConfig`: RS256 only, issuer, audience, mandatory `exp`, `uid` and `roles` claims. Authorities come only from the signed `roles` claim.
- The dev token issuer (`/auth/login`, `DevTokenService`, `DevJwtKeys`) exists only in the `dev` and `test` profiles and signs with an RSA key generated in memory at startup. Any other profile needs `authguard.jwt.public-key-location` or the app refuses to start.

**Why.** These are the conventions AuthGuard's architecture rules will enforce in Phase 3, so they are explicit and uniform from the start. Each is covered by an integration test listed in `threat-model/threats.md`.

**Cost.** Roles live in the token, so a role change takes effect only when the current token expires (15 minutes). Recorded as accepted threat T31.

## D8. Container build works without BuildKit (2026-12-17)

**Decision.** `app/Dockerfile` uses only classic-builder syntax: a separate `dependency:go-offline` layer instead of a BuildKit cache mount, and `RUN chmod` instead of `COPY --chmod`.

**Why.** On the author's machine `~/.docker/cli-plugins/docker-buildx` is a dangling link to a removed Docker Desktop, so Compose falls back to the classic builder. Rather than install a plugin, the Dockerfile works with both builders, including BuildKit on CI runners.

**Cost.** The classic builder is deprecated upstream. Installing `docker-buildx` (for example with Homebrew) is optional and would not require Dockerfile changes.

**Also decided.** The runtime image has no `curl` or `wget`, so there is no container healthcheck. `make up` waits for `/actuator/health` from the host instead (`scripts/wait-healthy.sh`).

## D9. Threat model generated from one YAML source (2026-12-17)

**Decision.** `threat-model/threats.yaml` is the only hand-edited file. `threat-model/generate.py` (run with `uv`) produces the Threat Dragon v2 JSON and `threats.md`, validates the JSON against the official schema (vendored from Threat Dragon v2.6.2), and fails if any referenced test method does not exist. `make test` runs it in `--check` mode.

**Why.** One source avoids the JSON and the table drifting apart, and the "threats with a verifying test" metric is computed, never typed.

**Notes.**
- Threat Dragon's statuses are NA, Open and Mitigated. Accepted risks export as `Open` with score `Accepted`.
- Threat Dragon's own demo model sets `strokeDasharray` to `null`, which its schema rejects; the generator emits `""`.
- Python dependencies are pinned in the script header: PyYAML 6.0.5, jsonschema 4.26.0 (latest on PyPI on 2026-12-17).
