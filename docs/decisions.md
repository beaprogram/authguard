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
| actionlint (added 2026-12-24, D19) | `rhysd/actionlint` | 1.7.12 | `sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667` |
| PostgreSQL | `postgres` | 18.7-alpine | `sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5` |
| JRE (app image) | `eclipse-temurin` | 25-jre-noble | `sha256:e1f573688f5faf6da5726c0edc3a52bfd8b160f512532ba3aa5a37a79d5c9ffb` |

Digests were read from the Docker Hub API on 2026-12-17. Gitleaks v8.30.1 is the latest upstream release (2026-03-21), confirmed against the GitHub releases API.

*Updated 2026-12-24 (Phase 7, D20):* the JDK build image and the JRE runtime image were moved to the current `eclipse-temurin` 25 digests (JDK `sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1`, JRE as in the table) and the runtime stage now applies Ubuntu security updates at build time.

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

**Branch model.** (Since D13 the branch is built from patch files instead of being rebased by hand; the rest of this record still holds.) `vulnerable` is `main` plus one commit per planted flaw, each titled `VULN-NN: ...`. It is rebased onto `main` whenever `main` changes, so the only difference between the branches is the planted flaws. Test sources are identical on both branches; `benchmark/verify_exploits.py` refuses to run if they differ or if `vulnerable` is not based on the current `main`. The planted code carries no comments that point at the flaw, so scanners get no hints. The branch is never pushed to any deployment target.

**Ground truth.** `benchmark/ground-truth.yaml` lists every flaw with id, file, line, a unique `anchor` (text on that line), endpoint, CWE list, OWASP category and a one-line description. Line numbers are never typed by hand: `benchmark/ground_truth.py --ref vulnerable --fix` computes them from the anchors, and `make ground-truth` fails if any is stale. For a flaw that is a missing check, the location is where the check belongs.

**OWASP mapping.** Each flaw gets one OWASP Top 10 **2021** category, chosen by the nature of the flaw (for example a hard-coded signing secret is A02 Cryptographic Failures, a hard-coded AWS key is A07), plus an OWASP API Security Top 10 **2023** category where one applies. The 2021 edition is used because it is the edition whose categories were checked for every flaw here; mappings to newer editions are not claimed.

**Exploit tests.** Each flaw has one test in `app/src/test/java/dev/authguard/ledger/exploits/`. Runtime flaws are exercised through the HTTP API in `PlantedFlawExploitIT` (Testcontainers PostgreSQL). Flaws in the dependency set, config, Dockerfile and Terraform are checked statically in `PlantedFlawStaticCheckTest`, because they have no endpoint to exploit on localhost. A test must **pass** on `main` and **fail with an assertion** on `vulnerable`; an error (for example the context failing to start) does not count. `make exploits` runs both branches in separate git worktrees under `$AUTHGUARD_CACHE/worktrees` and writes `benchmark/results/exploit-verification.md` and `.json` from the surefire and failsafe XML reports.

**Secret flaws.** VULN-05 (HS256 signing secret) and VULN-10 (AWS key pair) are fake and listed with `planted_value` in the ground truth. VULN-10 uses a random-looking fake key id (the value is in the ground truth) rather than `AKIAFAKEFAKEFAKEFAKE` because Gitleaks' default AWS rule ignores the low-entropy form (D10); a planted secret that no default scanner can see would only measure the entropy filter. The VULN-05 exploit test reads the secret from the ground truth file instead of repeating it in test code.

## D13. Planted flaws as patch files; the fake AWS key on a GitHub remote (decided 2026-12-22)

**Status.** Decided by the user before Phase 5. Replaces the open questions recorded on 2026-12-21.

**Patches are the source of truth.** Every planted flaw is one patch file: `benchmark/flaws/vulnerable/VULN-NN.patch` and `benchmark/flaws/holdout/H-NN.patch`, committed on `main`. `benchmark/flaws.py build --set <set>` (and `make flaws`) applies a set's patches in id order on top of `main` with `git am --3way` and points the local branch `vulnerable` or `holdout` at the result. The branches are build output: they are rebuilt whenever they are needed, never edited by hand and never pushed, so `main` can move freely and **no force-push is ever needed**. CI builds them the same way from a checkout of `main`.

**Reproducible.** Builds use a fixed committer identity and the patch's author date as committer date, so the same `main` and the same patches always produce the same commit ids. The patch flow was proven before the switch: the 19 patches exported from the hand-rebased branch rebuilt a tree identical to it (`flaws.py check`). The old hand-rebased branch `vulnerable-pre-patches` was deleted on 2026-12-24, at the user's request.

**Guards.** `flaws.py` refuses a patch that touches tests, `authguard-rules/`, `authguard-testgen/`, `benchmark/` or `.github/` (test sources must stay identical, D12), a patch whose subject does not start with its flaw id, and a set whose patches do not match its ground-truth ids one to one.

**Changing a flaw.** Build the set, make a worktree of the branch, amend the flaw's commit there, then `flaws.py export --set <set> --from-ref <commit>`. When a change on `main` makes a patch stop applying, `make flaws` fails and names the patch; it is refreshed the same way.

**Fake AWS key and GitHub push protection.** VULN-10's fake key now lives in `benchmark/flaws/vulnerable/VULN-10.patch` on `main`, so it travels with every push of `main`. When the GitHub remote is added and push protection blocks the first push, the user grants **one** bypass for this value with the reason "used in tests", and the bypass is recorded here (date and the alert it closed). The value is fake and listed in `benchmark/ground-truth.yaml`. Gitleaks on `main` ignores `benchmark/flaws/` by path (`.gitleaks.toml`, the same reasoning as for the ground truth file, D10); a planted secret in application code is still found on the built branch.

**Remote setup (Phase 6, 2026-12-24).** The key id and its fake secret (`fakeAuthGuardBenchmarkOnly...`) occur on `main` in `benchmark/flaws/vulnerable/VULN-10.patch` and `benchmark/ground-truth.yaml`, nowhere else. GitHub push protection is on by default for public repositories; for a private repository without GitHub Advanced Security it does not run. Procedure: the user creates the repository and pushes `main` only (never `vulnerable`, `holdout` or `pr/*`). If the push is blocked, the user opens the link GitHub prints for this one secret, chooses "It's used in tests", and pushes again. The outcome is recorded below.

*Outcome (2026-12-24):* the user created the public repository `beaprogram/authguard` with `gh` and pushed `main`. The push was **not** blocked, although the fake key pair is in `VULN-10.patch` and `ground-truth.yaml` on `main`. The repository settings (GitHub API) show secret scanning and push protection enabled; the secret-scanning alerts API listed no alert after the push, and none again at the end of Phase 7 (checked with `gh api repos/beaprogram/authguard/secret-scanning/alerts`). No bypass was needed, so none was granted. Likely reason: GitHub's AWS detection checks key pairs more strictly than Gitleaks' pattern rule; it was not investigated further. Gitleaks in CI still finds the key on the built flaw branch (`make flaw-gate`, VULN-10).

**Reports.** Every results commit moves `main`; the built branches simply follow on the next build. Reports record the commits they tested.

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

**Amended 2026-12-22 (user's decision before Phase 5).** The tag `authguard-freeze` is on `924a553` (end of Phase 4). The user chose the five holdout flaws H-01 to H-05. They are planted as patches (`benchmark/flaws/holdout/`, D13) and listed in `benchmark/ground-truth.yaml` with `holdout: true` and ids `H-NN`, instead of a separate holdout file. Their exploit tests are in `HoldoutExploitIT` on `main`. They were planted without opening or changing any rule, the policy or the generator. The planter did write those rules in Phases 3 and 4, so the planter's knowledge of them cannot be removed; the user's choice of the flaws is what limits it.

To give H-05 something to leak, `main` gained a user email field (schema, entity, `/api/me` and the admin user list) before the holdout patches were written. No endpoint was added on `main`, so the frozen policy still covers it.

**Change control after the freeze.** No change to `authguard-rules/` or `authguard-testgen/` without the user's approval. Every approved change is listed in the README section "Changes after the freeze", and results from before and after it are reported separately.

**Reporting.** Phase 5 reports detection for the original set (VULN-NN) and for the holdout set (HOLD-NN) in separate tables, for every tool. A combined figure, if shown, always appears next to the two separate ones.

## D16. Authorization test generator: endpoint source and test style (2026-12-22)

**Endpoint source: `RequestMappingHandlerMapping`, not the OpenAPI spec.** The generator reads the endpoints from Spring's request mapping registry in the started test context. That registry is the routing table that serves requests, so an endpoint added without documentation is still found; a missing or wrong annotation in a hand-maintained or generated spec cannot hide it. An OpenAPI spec would need springdoc as a new runtime dependency of ledger-api (more attack surface in the target) or a hand-written file that can drift from the code, and a planted endpoint that was left out of the spec would be invisible exactly when it matters. The cost: the generator is tied to Spring MVC, and actuator endpoints (a separate mapping) are not discovered.

**Black-box HTTP on localhost.** Each check is a real HTTP request to the app started with `@SpringBootTest(webEnvironment = RANDOM_PORT)`, Testcontainers PostgreSQL and the dev seed users (D10). The whole filter chain, method security and the service layer run as in production, so the checks do not depend on how authorization is implemented. The runner refuses non-loopback base URLs.

**Default deny for unlisted endpoints.** A served endpoint that the policy does not list fails a coverage check and is also probed with the default expectations (users denied, anonymous asked to authenticate). A new endpoint therefore fails the build until its policy entry is written on purpose, the same idea as the exemption allowlist (AG-ARCH-07). Stale policy and ignore entries also fail.

**Policy from intent.** `authguard-testgen/policies/ledger-api.yaml` follows the endpoint table and D7, not the current code. It is identical on `main` and `vulnerable` (checked by `benchmark/verify_authz.py`) and frozen with the rules (D15).

**How a planted flaw counts as caught.** `benchmark/verify_authz.py` maps failed checks to ground-truth flaws by endpoint. It reports "access granted" only when a request that the policy says must be refused got a 2xx, and "flagged only" when the endpoint failed a check without such proof (a coverage failure, or a probe answered with another error status). Phase 5 scoring will use the same distinction.

## D17. Scoring rule (user's decision, 2026-12-22, written before any score)

**Rule (the user's).** A finding matches a flaw if it is in the same class and method as the flaw, OR on the same endpoint (HTTP method and path). Line numbers are reported but never used for matching. Each flaw counts once per tool. A finding that matches no flaw is a false positive.

**How it is applied** (`benchmark/score.py`):
- A flaw's class and member are in `benchmark/ground-truth.yaml`, computed from its anchor by `benchmark/javasrc.py`. "Method" covers methods, constructors (`<init>`) and fields: VULN-05 is a field.
- A finding's class and member come from the tool where it reports them (ArchUnit messages name the member; a lambda body `lambda$name$0` belongs to `name`). For findings that report only a file and line (Semgrep), `javasrc.py` finds the enclosing class and member in that file on the scanned branch. This is the only use of a line number.
- Endpoints compare HTTP method and path template; query strings are ignored, path variables match any value (a ZAP URL `/api/accounts/7` is on `GET /api/accounts/{id}`). Only flaws whose endpoint is one method and one path take part in endpoint matching; VULN-04, VULN-05 and VULN-14 name "all" or "any" endpoints and match by class and member only.
- **Addition for flaws with no class, member or endpoint** (VULN-09 dependency, VULN-10 config secret, VULN-11 Dockerfile, VULN-12 Terraform): a finding matches if it is in the same file. Without this, no tool could ever match them and every true finding there would count as a false positive. This addition is the scorer's, flagged to the user with the Phase 5 results.
- A finding may match several flaws; each matched flaw counts once for that tool.
- Each set is scored on its own branch: original flaws on `vulnerable`, holdout flaws on `holdout`. On `holdout`, a finding that matches no holdout flaw is a false positive, including findings that would match an original flaw (those flaws are not on that branch).
- "Caught only by AuthGuard": flaws AuthGuard matches and no other tool in the table matches.

**Known weakness, reported rather than patched.** The rule matches by location only, not by kind of weakness, so an unrelated finding on a flawed endpoint (for example a missing header) counts as catching that flaw. The results list, for every caught flaw, the findings that matched it, so such matches are visible.

**Amended 2026-12-24 (user's decision, before any score was computed).** A finding counts as a catch only if it matches by location as above **and** its category is relevant to the flaw: the same CWE, or a CWE in the same family.
- *Reason:* the location-only rule counted unrelated findings as catches. The first ZAP run on `vulnerable` (raw output only, nothing scored) showed the case: a missing Cross-Origin-Resource-Policy header (CWE-693) reported on nearly every endpoint, so it would have "caught" most access-control flaws. No score existed when the rule changed, so this is not tuning to a result.
- *Family* (`benchmark/cwe.py`): a CWE plus all its ancestors through ChildOf relations in the Research view (CWE-1000) of the official MITRE catalog, downloaded once and recorded by version and SHA-256. Pillars (for example CWE-284, CWE-693, CWE-664) are left out, because each spans unrelated weaknesses. Two CWEs are related when their families overlap. Categories and unknown ids are related only to themselves.
- *Finding CWEs:* the tool's own metadata (Semgrep rule `cwe`, ZAP `cweid`). Where a tool reports none, `benchmark/finding-cwes.yaml`, committed before scoring: ArchUnit rules use the CWEs in their row of the frozen rule catalog (`authguard-rules/README.md`, read at scoring time); the generated authorization checks use CWE-285 Improper Authorization, because they test who may call what. A finding without any CWE is never relevant.
- *Flaw CWEs:* as recorded in `benchmark/ground-truth.yaml` (Phase 2 for VULN-NN, Phase 5 for H-NN); none was changed for this amendment. The same author assigned the flaw CWEs and the AuthGuard rule CWEs, which can favor AuthGuard on the original set; the holdout set and the per-flaw evidence are the check on that.
- *Reporting:* flaws matched by location with no relevant finding appear in a separate column "location only, not counted", and the evidence table marks such findings "(location only)". A finding with no counted match is a false positive, so location-only findings are included in the false-positive count.

**Post-score additions, 2026-12-24 (user's decisions after reviewing the first scores).** The strict scores above stay the headline and are not changed. Two additions only change how results are presented or add a separate, labeled analysis:
- *Generated checks: proven access vs policy-drift flag.* A failed generated check is **proven access** if it is a policy or probe check that got a 2xx where the policy expects deny or 401, for a caller who does not own the requested resource. Probes of unlisted endpoints use the resources named in the policy's `unlisted.path_values`; the persona that owns them (read from the frozen policy, `resources.<name>.as`) is that resource's owner, so its 2xx proves nothing. A write by the wrong user that succeeds is a 2xx and is covered. Every other failed check (endpoint missing from the policy, a non-2xx status such as 400, or the owner's own access) is a **policy-drift flag**: real drift between the app and the policy, but no proof of access. Both are shown for both sets. The headline AuthGuard row counts proven access only; the README quotes that row.
- *Sensitivity: accepted locations from patch diffs* (a post-score sensitivity analysis, never the headline). Each flaw also accepts every class and member that the diff of its own patch touches on the built branch (`git diff -U0` of the flaw's commit, mapped with `javasrc.py` on that commit; a pure deletion maps to the line after it), and every non-Java file the diff touches. Computed by `score.py`; nothing is picked by hand. The CWE condition and the endpoint rule are unchanged. Shown as a second, separately labeled table with false-positive counts under both rules, plus the accepted locations per flaw.

## D18. Benchmark setup: tools, targets and what counts as one finding (2026-12-22, before any score)

**Runs.** Each tool runs on the built `vulnerable` and `holdout` branches, in worktrees, with the rules, policy and generator checked against the `authguard-freeze` tag first. Raw output goes to `benchmark/results/raw/<branch>/`, wall-clock time per tool run to the same folder. Times include builds; images are pulled before timing starts.

**Semgrep, default rules.** The public `p/default` ruleset from the Semgrep registry is downloaded once (one of two downloads of the benchmark, with the CWE catalog for D17; both fetch public data and send no code) and cached under `$AUTHGUARD_CACHE/semgrep/`; its SHA-256 and rule count are recorded with the results. The scan itself runs offline with the pinned image (`--network none`, metrics off). Targets: the shipped code and deployment files, the same on every branch: `app/src/main`, `app/pom.xml`, `app/Dockerfile`, `compose.yaml`, `infra/terraform`. One finding = one Semgrep result.

**OWASP ZAP.** The branch's stack is built and started with Docker Compose under its own project name and image tag (`benchmark/zap/compose.bench.yaml`), publishing no host port (the runner and ZAP reach the app as `localhost` from inside its network namespace, so nothing collides with `make up`), with the JWT lifetime raised to 4 hours so the token outlives the scan. ZAP runs in the ledger-api container's network namespace and targets `http://localhost:8080` only. Both scans send alice's bearer token (a USER, obtained from the dev login). Baseline scan: spider plus passive rules from the root. API scan: an OpenAPI document generated from the branch's controller source by `benchmark/zap/openapi_from_source.py`, so ZAP gets every routed endpoint, including ones the README does not document; this stands in for a springdoc spec without adding springdoc to the app. One finding = one ZAP alert type on one endpoint (method plus path template), from either scan, with risk Low, Medium or High; Informational alerts are not counted, as ZAP does not present them as vulnerabilities.

**AuthGuard.** The frozen rules and generator, run as in Phases 3 and 4: ArchUnit rules (one finding per violation), AuthGuard Semgrep rules on `app/src/main` (one per result) and the generated authorization checks (one per failed check). AuthGuard's score is the union of the three; each part is also shown on its own.


## D19. CI pipeline and merge gate (2026-12-24, Phase 6)

**Decision.** GitHub Actions runs on every pull request and every push to `main` (`.github/workflows/ci.yml`). Seven suites run in parallel jobs, each through the same script used locally, `ci/scan.py`; a final `gate` job reads all results and decides with `ci/gate.py`. Locally, `make ci` runs the same suites and gate on the committed `HEAD` against `main`.

| Suite | What runs (pinned images, D4) | Gate policy |
|---|---|---|
| tests | `check-pins`, threat model check, ground truth check, ledger-api unit and integration tests (exploit tests included) | any failure blocks |
| authguard | frozen ArchUnit rules, AuthGuard Semgrep rules, generated authorization checks | any finding blocks |
| semgrep | Semgrep with the public `p/default` ruleset on the same targets as D18 | new High or Critical blocks |
| trivy | dependencies of `app/pom.xml` and the built ledger-api image; CycloneDX SBOMs of both | new High or Critical blocks |
| gitleaks | secrets in the commits of the change (base..head), with the head's `.gitleaks.toml` | any new secret blocks |
| checkov | `infra/terraform` and `app/Dockerfile` | new failed check blocks |
| zap | baseline and API scans of the Compose stack as alice, on localhost only (as D18) | new High blocks |

A separate `repo checks` job lints the workflows with the pinned actionlint image and checks that every planted-flaw patch still applies and the ground truth still matches; the gate fails if it fails.

**"New" means new against the base, scanned in the same run.** For a pull request the head is the merge commit GitHub builds and the base is its first parent (the target branch); for a push the base is the previous tip. A suite scans the base only when the head has a finding of the blocking class, because otherwise nothing at the head can be new. Comparing against the base scanned with the same ruleset and the same vulnerability database in the same run means a pull request is judged only by what it changes: a CVE published today for an unchanged dependency, or a rule added to `p/default`, does not block an unrelated change. The cost is that such findings never block anything by themselves; they stay visible in every run's results and in code scanning. A scheduled full scan of `main` surfaces them: added in Phase 7 (D20).

**Fingerprints, not line numbers.** A finding is identified by tool, rule and a location without line numbers: the enclosing class and member for Java code (`benchmark/javasrc.py`), else a hash of the normalized source line; the endpoint for generated checks and ZAP; package and vulnerability id for Trivy; check and resource for Checkov; file and a hash of the secret for Gitleaks. Moving code does not create a "new" finding; a second copy of the same finding does (counts are compared, not sets). Gitleaks' raw report holds the matched secret, so it is read in a temporary folder and only the hash is kept.

**Severity mapping.** Semgrep ERROR is High, WARNING Medium, INFO Low. Trivy keeps its own severity. ZAP risk 3 is High, 2 Medium, 1 Low. Checkov without a Prisma Cloud account reports no severity, so every failed check counts as High: a new misconfiguration blocks until it is fixed or skipped with an inline, reviewed justification. Every Gitleaks finding is High.

**Changes to the controls themselves.** A pull request that changes `authguard-rules/`, `authguard-testgen/`, `ci/`, `.github/`, `.gitleaks.toml`, `images.env` or `scripts/semgrep.sh` is blocked until a reviewer adds the label `security-reviewed`. Pushes and local runs list such changes without blocking, since on `main` they arrive through reviewed pull requests. This makes the D15 rule ("no rule, policy or generator change without the owner's approval") a mechanical check instead of a promise, and it also covers the pipeline that enforces it.

**Reporting.** Each suite uploads its results as an artifact and a SARIF file to GitHub code scanning (needs a public repository or GitHub Advanced Security; the upload may fail without affecting the gate). The Trivy job uploads both CycloneDX SBOMs. The gate writes a job summary with every blocking finding and the **pipeline time**, measured from the run's start (`run_started_at` from the GitHub API) to the gate. No pipeline time exists until the workflow has run on GitHub; until then it is TBD. `ci/pipeline_time.py --run <id>` then records it from that run (gate measurement plus each job's duration, read from the GitHub API) into `benchmark/results/pipeline-time.md`; `benchmark/report.py` puts it in the README (D20).

**Planted flaws as pull requests.** `benchmark/flaws.py build-one --id <id>` builds one flaw as a pull request: `pr/<id>-base` is `main` plus the flaw's prerequisites, `pr/<id>` adds the flaw. Prerequisites are found mechanically: earlier patches of the same set that touch a file the flaw (or another prerequisite) touches; most flaws have none. `make flaw-gate` (`ci/flaw_gate.py`) sends every flaw through all suites and the gate, plus a control pull request without a flaw that must pass, and writes [`benchmark/results/flaw-gate.md`](../benchmark/results/flaw-gate.md). Because AuthGuard and tests block on any finding, a flaw whose base already contains a prerequisite flaw would be blocked by that alone; the report therefore also shows, per suite, only the findings new against the flaw's own base, and whether anything other than the flaw's own exploit test blocks it. On GitHub the same runs are the manual workflow `flaw-gate.yml`, which builds each flaw inside the runner from the patches: nothing is pushed and nothing is deployed.

**Threat model.** T14, T22, T23 and T32 were "verification pending Phase 6". Each now names the static check test that verifies the control on `main` and, in a new `gated_by` field checked by `threat-model/generate.py`, the CI suites whose gate blocked the matching planted flaw in `make flaw-gate` (VULN-09 Trivy, VULN-10 Gitleaks, VULN-12 Checkov, VULN-11 Checkov and Semgrep).

**Not done, by choice.** DefectDojo (optional in the plan) is not set up: SARIF in code scanning and the job summary cover reporting for one repository, and a DefectDojo instance would be one more service to run. TruffleHog is not added next to Gitleaks: one secret scanner is enough for the gate, and two would need their findings de-duplicated.

**Actions are pinned to full commit SHAs** (a tag can be moved; a SHA cannot), each checked against its release on 2026-12-24. Workflows get `contents: read` by default; only the scan jobs may write code-scanning results, and only the gate reads the Actions API. Checkouts do not keep the token (`persist-credentials: false`), and values from events reach scripts through environment variables, never by expanding them inside `run:` blocks.

| Action | Version | Commit |
|---|---|---|
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/setup-java` | v6.3.0 | `d1374f8ac74474200d16ef8ecee22c7ae7a51880` |
| `actions/upload-artifact` | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| `github/codeql-action/upload-sarif` | v4.39.7 | `536ab0cf61cdc964bbc218ac93b5274e7c297b2c` |
| `astral-sh/setup-uv` | v10.4.2 | `36300bab3f61b84e19f32b6bd26b7897f3c7e951` |

**Cost.** Base scans double a suite's time when the head has blocking-class findings; the image build and ZAP dominate. Trivy resolves Maven dependencies through Maven itself and reads the local repository offline, because Maven Central rate-limited Trivy's own per-POM requests (HTTP 429) during the first test run.

## D20. Phase 7: findings on main, weekly scan, reproducible downloads, generated docs (2026-12-24)

**First GitHub run.** The first push of `main` (run 51624265377) had no previous tip, so every suite scanned in full without a base, and four suites blocked. Each was fixed or triaged before Phase 7 went on; the next push and a manual full scan of the same commit both passed. Pipeline time comes from the push run that passed (`benchmark/results/pipeline-time.md`).

- *Semgrep:* the registry now serves `p/default` as YAML, not JSON. `benchmark/download.py` fetches it once (TLS through `certifi`, since a uv-managed Python may have no CA store), accepts either format, stores it as JSON in the cache and records a SHA-256 of the rules themselves (canonical JSON of the sorted rules), so a change of serialization is not mistaken for a change of rules. The benchmark and CI share this code.
- *CWE catalog:* `benchmark/cwe.py` downloads the pinned CWE 5.1 archive (`cwec_v5.1.xml.zip`), not `cwec_latest`, and checks its SHA-256, so D17 scores do not move when MITRE publishes a new version.
- *Trivy:* the JRE base image still shipped `login` and `passwd` affected by CVE-2026-150246 (High) in its newest digest. The runtime stage of `app/Dockerfile` now runs `apt-get upgrade` for the Ubuntu security updates; Trivy reports no High or Critical finding on the image after that. VULN-11's patch was refreshed because its context moved (D13).
- *Gitleaks:* three historical commits of this file quoted the fake VULN-10 key id. The literal was removed from the current text, and `.gitleaks.toml` allows exactly that key id in exactly this file (both conditions, `condition = "AND"`). A full-history scan went from 3 findings to 0; the planted key in the VULN-10 flaw is still found.
- *Checkov:* two findings were triaged, see below.

**Accepted findings.** `ci/accepted-findings.yaml` lists findings the gate stops counting as blocking, each with suite, line-free fingerprint, kind (`false-positive` or `accepted-risk`), reason and review date. They stay in every report, marked "accepted". An entry that no longer matches any finding is reported as stale. The file is under `ci/`, so a pull request that adds an acceptance needs the `security-reviewed` label (D19). Current entries: Semgrep `detected-bcrypt-hash` on the three dev seed users (documented demo passwords, D10; false positive); Checkov `CKV_DOCKER_7` (the base images are pinned by digest through `ARG`, which Checkov reads as an unpinned `latest`; false positive); Checkov `CKV_DOCKER_2` (no `HEALTHCHECK`: the JRE image has no `curl` or `wget`, and adding one would add attack surface; health is served at `/actuator/health` for an orchestrator's HTTP probe, and `scripts/wait-healthy.sh` and CI poll it from outside the container; accepted risk).

**Findings on main.** `make main-scan` runs every suite on `main` without a base, as the weekly run does, and `ci/main_findings.py` writes `benchmark/results/main-findings.md`: High or Critical findings before triage, accepted as false positive, accepted as risk, and open. Open must be 0 at the end of Phase 7. Low and Medium findings are listed but not triaged one by one; two ZAP Low findings are left open on purpose (see `docs/false-positives.md`).

**Weekly scan.** `ci.yml` also runs every Monday at 05:17 UTC on `main` and on manual dispatch. Without a base every finding of the blocking class counts, so a CVE published for an unchanged dependency, or a new `p/default` rule, fails the weekly run and shows up in code scanning even though it never blocks an unrelated pull request.

**Benchmark false-positive triage.** Under D17 a real flaw reported at a second location counts as a false positive, so "false positive" alone overstates the noise. `benchmark/fp-triage.yaml` gives every strict false positive of AuthGuard, Semgrep and ZAP a category (second location of a planted flaw, real signal with an unrelated CWE, real but low and not planted, or false positive), whether it is safe to ignore, and why. The scores are not changed by it.

**Generated documents.** `benchmark/report.py` writes the README results, planted-flaw and missed-flaw blocks, `docs/false-positives.md` and `docs/writeup.md` (from `docs/writeup.template.md`) using only `benchmark/results/`, the ground truth and the two triage files. It fails if a false positive has no triage entry, if a triage entry matches nothing, or if the write-up leaves 800 to 1,200 words. `make test` runs it with `--check`, so a results change without regenerated documents fails. `make demo` reruns the benchmark and the scan of `main`, regenerates the documents and then requires the README (score, results, planted-flaw and missed-flaw blocks) and the write-up to be unchanged: that is the reproduction check for a fresh clone. `docs/false-positives.md` is shown but not required to match, because it names single findings and ZAP reports a passive alert once per URL under whichever request reached it first: between the Phase 5 and Phase 7 benchmark runs the Cross-Origin-Resource-Policy alert on `/api/me` moved from GET to PATCH, with the same counts. The pipeline time and the flaw-gate rows are not rerun by `make demo`: the first needs GitHub, the second runs with `make demo FULL=1` or `make flaw-gate`.

**Flaw gate rerun on the Phase 7 `main`.** `make flaw-gate` was rerun on `main` after the Phase 7 changes: 24 of 24 blocked, control passed, 23 of 24 blocked by something other than the flaw's own exploit test (H-05 is the exception, as in Phase 6). In that run the authguard suite of VULN-17 could not start once: Testcontainers' PostgreSQL refused the connection during SSL setup, before any check ran. The gate blocked it as a suite error, but an error is not a catch, so the report showed VULN-17 as blocked only by its exploit test. A second `make flaw-gate` reused the per-commit cache (errors are never cached), repeated only that one suite, and it blocked on its findings (AG-ARCH-05 and the generated checks), as in Phase 6. That is why `flaw-gate.md` shows "reused" instead of a time for the other flaws.

**Freeze check without the tag.** The first fresh-clone `make demo` stopped at once: `benchmark/run_tools.py` refused to run because the tag `authguard-freeze` exists only locally (tags are not pushed, D15). The freeze check now compares the frozen paths with the frozen commit id `924a553c751b88d781954a04806df10ac5ee4904`, which every clone has, and where the tag exists it must point at that commit. The check is the same; it no longer depends on a local ref.

**Fresh caches.** `scripts/env.sh` takes `AUTHGUARD_CACHE` from the environment if it is set, inside `AUTHGUARD_CACHE_ROOT`, the folder the Colima VM mounts. A fresh-clone test can then start with empty caches without touching the normal ones.
