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

## D10. Demo credentials and the Gitleaks allowlist (2026-12-21)

**Decision.**
- Demo passwords (`alice-dev-password`, `bob-dev-password`, `admin-dev-password`) exist only for the `dev` profile seed (`db/dev-seed`, loaded only when that profile is active) and the README. Test passwords (`*-test-password`) exist only in test sources. Neither appears in `application.yml` or any non-dev configuration, and the dev login endpoint does not exist outside `dev` and `test` (T09, `ProdProfileIT`).
- `.gitleaks.toml` extends the default rules with two narrow allowlists: an exact regex for those demo passwords, and the path `benchmark/ground-truth.yaml`, which documents the planted fake secrets on purpose.

**Why.** So documentation and demo fixtures are not counted as findings in the benchmark, while the planted secrets in application code still are.

**Verified (2026-12-21, Gitleaks v8.30.1, pinned image).**
- `main` working tree (`dir` mode) and full history (`git` mode): 0 findings with the default rules. The demo passwords are below the generic rule's entropy threshold, so today the first allowlist is a guard, not a fix.
- In a scratch folder: a fake key in app config is still reported with this config; the same key in `benchmark/ground-truth.yaml` is suppressed.
- `AKIAFAKEFAKEFAKEFAKE` is **not** reported by the default `aws-access-token` rule (Shannon entropy 2.17, rule threshold 3). The planted key therefore uses `AKIAFAKE` followed by random characters, which is still obviously fake but realistic enough to be detectable. Planting an undetectable key would make Gitleaks look worse than it is.

**Benchmark consequence.** Gitleaks auto-loads `.gitleaks.toml` from the scan root. The "default rules only" run in Phase 5 must pass an explicit config containing only `[extend] useDefault = true`; the run with this file is the "after tuning" run.

## D11. Authorization test policy: 403 and 404 both mean "denied" (2026-12-21)

**Decision.** The Phase 4 policy file has an outcome `deny` that accepts 403 **or** 404, next to `allow` (2xx) and `unauthenticated` (401). It is not split into separate 403 and 404 expectations.

**Why.** By design (D7), ownership failures return 404 so callers cannot tell "not yours" from "does not exist", while role failures return 403. Both mean the request was refused. Treating them as one outcome keeps the policy about who may do what, not about which status the implementation chose.

**Guard against false passes.** A 404 also appears when a route does not exist at all, so `deny` alone cannot prove an endpoint is protected. The generator will therefore also run the `allow` case for the resource owner on every endpoint (2xx expected). A typo in a path then fails the allow case instead of silently passing the deny case.

## D12. The vulnerable branch, ground truth and exploit tests (2026-12-21)

**Branch model.** `vulnerable` is `main` plus one commit per planted flaw, each titled `VULN-NN: ...`. It is rebased onto `main` whenever `main` changes, so the only difference between the branches is the planted flaws. Test sources are identical on both branches; `benchmark/verify_exploits.py` refuses to run if they differ or if `vulnerable` is not based on the current `main`. The planted code carries no comments that point at the flaw, so scanners get no hints. The branch is never pushed to any deployment target.

**Ground truth.** `benchmark/ground-truth.yaml` lists every flaw with id, file, line, a unique `anchor` (text on that line), endpoint, CWE list, OWASP category and a one-line description. Line numbers are never typed by hand: `benchmark/ground_truth.py --ref vulnerable --fix` computes them from the anchors, and `make ground-truth` fails if any is stale. For a flaw that is a missing check, the location is where the check belongs.

**OWASP mapping.** Each flaw gets one OWASP Top 10 **2021** category, chosen by the nature of the flaw (for example a hard-coded signing secret is A02 Cryptographic Failures, a hard-coded AWS key is A07), plus an OWASP API Security Top 10 **2023** category where one applies. The 2021 edition is used because it is the edition whose categories were checked for every flaw here; mappings to newer editions are not claimed.

**Exploit tests.** Each flaw has one test in `app/src/test/java/dev/authguard/ledger/exploits/`. Runtime flaws are exercised through the HTTP API in `PlantedFlawExploitIT` (Testcontainers PostgreSQL). Flaws in the dependency set, config, Dockerfile and Terraform are checked statically in `PlantedFlawStaticCheckTest`, because they have no endpoint to exploit on localhost. A test must **pass** on `main` and **fail with an assertion** on `vulnerable`; an error (for example the context failing to start) does not count. `make exploits` runs both branches in separate git worktrees under `$AUTHGUARD_CACHE/worktrees` and writes `benchmark/results/exploit-verification.md` and `.json` from the surefire and failsafe XML reports.

**Secret flaws.** VULN-05 (HS256 signing secret) and VULN-10 (AWS key pair) are fake and listed with `planted_value` in the ground truth. VULN-10 uses `AKIAFAKEQ7RZ4M2XWT6N` rather than `AKIAFAKEFAKEFAKEFAKE` because Gitleaks' default AWS rule ignores the low-entropy form (D10); a planted secret that no default scanner can see would only measure the entropy filter. The VULN-05 exploit test reads the secret from the ground truth file instead of repeating it in test code.

## D13. Open: the vulnerable branch on a GitHub remote (noted 2026-12-21, decide before Phase 6)

**Status.** Open. No remote exists yet. Both points below must be settled before the Phase 6 pipeline is pushed.

**1. Push protection may block the fake AWS key.** GitHub secret scanning push protection can reject a push that contains a string matching a supported secret pattern, and VULN-10 deliberately uses a realistic-looking key (`AKIAFAKEQ7RZ4M2XWT6N`, see D10 and D12). Whether this exact value is blocked has not been tested. Options:
- (a) When the first push is blocked, use GitHub's bypass with the reason "used in tests" for that one value, and record the bypass here. The key stays on the branch as it is.
- (b) Do not push `vulnerable` at all. CI checks out `main` and rebuilds the vulnerable tree from a committed patch series. The patch contains the same key, so this only helps if the patch is stored in a form that the pattern does not match, which in turn changes what the scanners see. Not preferred.
- (c) Push `vulnerable` only to a separate private repository used for the benchmark.

Whatever is chosen, the repository visibility must be decided with rule 3 in mind: pushing source is not a deployment, but no workflow may ever deploy or publish a build of `vulnerable`.

**2. Rebasing means force-pushes.** D12 rebases `vulnerable` onto `main` after every `main` commit, which rewrites its history. Options:
- (a) Keep rebasing and push with `git push --force-with-lease origin vulnerable`. Branch protection applies to `main` only; `vulnerable` stays unprotected.
- (b) Once a remote exists, switch from rebase to `git merge main` on `vulnerable`, so every push is a fast-forward. `benchmark/verify_exploits.py` only requires that `main` is an ancestor of `vulnerable` and that test sources are identical, so it works unchanged; `git log main..vulnerable` then also shows merge commits next to the 18 flaw commits.

**Related.** Every commit of `benchmark/results/` on `main` makes `vulnerable` need another rebase, and the report then names a `main` commit that is one behind. The report records the exact commits it tested, so this is correct but noisy; a fix (for example recording the tested source tree instead of commit ids) can be decided together with the points above.

## D14. AuthGuard rules: design (2026-12-21)

**Generic rules, per-application configuration.** The ArchUnit rules (`authguard-rules/src/main`) know only framework conventions. `AuthGuardConfig` names the application's JWT class, ownership guard, owned repositories, exemption annotation and privileged field types. Framework types are referenced by name, so the rule library depends on ArchUnit alone and can be reused on another Spring service.

**Rule ids are stable.** `AG-ARCH-01..07` and `AG-SEM-01..05` appear in rule descriptions, Semgrep metadata (`authguard_id`), reports and the Phase 5 scoring.

**Explicit, reviewable exceptions.** Methods that read owned data without `OwnershipGuard` on purpose carry `@OwnershipExempt("reason")`, and AG-ARCH-05 rejects a blank reason. The annotation lives in ledger-api (class-file retention, no runtime effect) rather than in authguard-rules: authguard-rules already depends on ledger-api for its tests, and the reverse dependency would make a module cycle. Endpoints may skip AG-ARCH-01 only through the config allowlist, which is empty for ledger-api.

**No silent passes.** A misspelt configured class fails `configuredClassesExist`; ArchUnit's `failOnEmptyShould` (default on) fails a rule that checked nothing; a mutation check during development (removing one exemption) made AG-ARCH-05 fire at the right line.

**Semgrep offline.** `scripts/semgrep.sh` runs the pinned image (D4) with `--network none`, `--metrics=off` and the version check disabled, on local rule files only. Nothing leaves the machine.

**Running the rules alone.** `make rules` must work on the `vulnerable` branch, where many of ledger-api's own tests fail by design. The root pom property `authguard.skipAppTests` (default `false`) sets surefire's and failsafe's `skip` in ledger-api; `make rules` sets it to `true`. `-DskipTests` keeps working as before because it is a different parameter. The default lives in the root pom because VULN-09 edits ledger-api's `<properties>` and would conflict on every rebase.

**Gate on the current checkout.** `make test` now also runs the Semgrep rule tests and the Semgrep rules on `app/src/main`, and the ArchUnit rules run in the normal `verify` of authguard-rules. Any finding fails the build.

**Open for Phase 5.** A rule finding is not always on the ground-truth line: AG-ARCH-06 reports the controller method that binds the body (`MeController`) while VULN-06's ground truth points at the service that applies the role, and AG-ARCH-02 reports field and constructor dependencies with line 0. The scoring rule (same file and line window, same endpoint, or extra accepted locations per flaw in the ground truth) will be decided and documented in Phase 5, before any score is computed.

## D15. Rules freeze and a holdout set against overfitting (2026-12-21)

**Problem.** The same project writes the planted flaws and the rules that detect them, so a score on the planted set alone can be called overfitted.

**Freeze.** AuthGuard is frozen at the end of Phase 4: the commit that receives the "go" for Phase 5 is tagged `authguard-freeze` (local tag). Frozen paths: `authguard-rules/` (ArchUnit rules, their configuration, the exemption allowlist, Semgrep rules) and `authguard-testgen/` (generator and authorization policy). The Phase 5 scoring refuses to run if any frozen path differs from the tag (`git diff --quiet authguard-freeze -- authguard-rules authguard-testgen`). A later fix to a rule is allowed only as a new, separately reported run, never by rewriting the frozen results.

**Holdout set.** After the freeze and before any score is computed, 4 to 5 new access-control flaws are planted on a separate branch `holdout`, based on `main` with the frozen paths unchanged, one commit per flaw (`HOLD-NN: ...`), without changing any rule or the policy. They follow the same rules as the planted set (D12):
- own ground truth `benchmark/holdout-ground-truth.yaml`, same schema, ids `HOLD-NN`;
- one exploit test per flaw in a separate class `HoldoutExploitIT` on `main`, which must pass on `main` and fail with an assertion on `holdout`, verified by the same scripts with `--vulnerable-ref holdout`;
- the flaw list and ground truth are committed before AuthGuard or any scanner is run on `holdout`.

The user may pick or approve the holdout flaws before they are planted, which removes the planter's knowledge of the rules from the choice.

**Reporting.** Phase 5 reports detection for the original set (VULN-NN) and for the holdout set (HOLD-NN) in separate tables, for every tool. A combined figure, if shown, always appears next to the two separate ones.

## D16. Authorization test generator: endpoint source and test style (2026-12-22)

**Endpoint source: `RequestMappingHandlerMapping`, not the OpenAPI spec.** The generator reads the endpoints from Spring's request mapping registry in the started test context. That registry is the routing table that serves requests, so an endpoint added without documentation is still found; a missing or wrong annotation in a hand-maintained or generated spec cannot hide it. An OpenAPI spec would need springdoc as a new runtime dependency of ledger-api (more attack surface in the target) or a hand-written file that can drift from the code, and a planted endpoint that was left out of the spec would be invisible exactly when it matters. The cost: the generator is tied to Spring MVC, and actuator endpoints (a separate mapping) are not discovered.

**Black-box HTTP on localhost.** Each check is a real HTTP request to the app started with `@SpringBootTest(webEnvironment = RANDOM_PORT)`, Testcontainers PostgreSQL and the dev seed users (D10). The whole filter chain, method security and the service layer run as in production, so the checks do not depend on how authorization is implemented. The runner refuses non-loopback base URLs.

**Default deny for unlisted endpoints.** A served endpoint that the policy does not list fails a coverage check and is also probed with the default expectations (users denied, anonymous asked to authenticate). A new endpoint therefore fails the build until its policy entry is written on purpose, the same idea as the exemption allowlist (AG-ARCH-07). Stale policy and ignore entries also fail.

**Policy from intent.** `authguard-testgen/policies/ledger-api.yaml` follows the endpoint table and D7, not the current code. It is identical on `main` and `vulnerable` (checked by `benchmark/verify_authz.py`) and frozen with the rules (D15).

**How a planted flaw counts as caught.** `benchmark/verify_authz.py` maps failed checks to ground-truth flaws by endpoint. It reports "access granted" only when a request that the policy says must be refused got a 2xx, and "flagged only" when the endpoint failed a check without such proof (a coverage failure, or a probe answered with another error status). Phase 5 scoring will use the same distinction.
