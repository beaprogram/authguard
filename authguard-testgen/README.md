# authguard-testgen

Generates and runs authorization checks for every endpoint of a Spring MVC application, as four personas: user A, user B, admin and anonymous. Nobody writes the per-endpoint tests: they come from the endpoints the app routes and from one YAML policy file.

## How it works

1. **Discover.** `SpringMvcEndpoints.discover` reads Spring's `RequestMappingHandlerMapping` from the running test context: every method and path pattern the app routes, with its handler method. Why this and not the OpenAPI spec: [docs/decisions.md, D16](../docs/decisions.md).
2. **Plan.** `Planner.plan` matches the served endpoints against the policy:
   - every case of every listed endpoint becomes one `policy` check per persona;
   - a served endpoint the policy does not list fails a `coverage` check and gets `unlisted_probe` checks with the policy's default-deny expectations;
   - a policy entry or `ignore` entry that matches no served endpoint fails a `coverage` check, so the policy cannot silently go stale.
3. **Run.** `Runner` logs in each persona through the API, looks up the resources the cases refer to (as their owner), then sends one HTTP request per check and compares the status with the expected outcome.
4. **Report.** Each check is a JUnit dynamic test, so a wrong outcome fails the build. `Report` also writes `target/authguard/authz-results.json`.

Outcomes (decisions D11):

| Outcome | Accepted statuses |
|---|---|
| `allow` | any 2xx |
| `deny` | 403 or 404 (ownership failures return 404 by design, D7) |
| `unauthenticated` | 401 |

Every case must name every persona, and every endpoint with a path id has an `allow` case for the owner, so a 404 from a wrong path fails that case instead of passing as `deny`.

## Policy file

`policies/ledger-api.yaml` is written from the intended behaviour (the endpoint table in the top-level README and D7), not from the code. Sections:

| Key | Meaning |
|---|---|
| `personas` | Login credentials per persona; an empty map is the anonymous persona |
| `login` | Login request and the JSON field holding the token |
| `resources` | Values looked up before the checks, as a persona: `get` path and a dotted `select` (for example `0.id`) |
| `ignore` | Served endpoints that are not API endpoints, each with a reason |
| `unlisted` | Path values, body and expectations for probes of unlisted endpoints |
| `endpoints` | `endpoint: METHOD /path`, then either one `expect` map or a list of `cases`; each case may set `path`, `query` and `body` |

`${name}` in a path value, query, body or login body is replaced by a resource or by the persona's `username` and `password`. An unknown key, a missing persona, an unknown outcome or an unknown variable is an error when the policy loads.

## Safety

`Runner.connect` refuses any base URL whose host is not a loopback address. The checks only ever call the app under test on `127.0.0.1`, started by `@SpringBootTest` with a Testcontainers PostgreSQL (pinned image from `images.env`) and the dev seed users (D10).

## Running

```sh
make authz         # build, self-tests and the generated checks on this checkout
make authz-verify  # main and vulnerable in worktrees, writes benchmark/results/authz-verification.*
```

Self-tests (`src/test/java/dev/authguard/testgen/*Test.java`) cover policy validation, planning, and the runner against a small loopback HTTP server with a correct and an IDOR version of one endpoint. The ledger-api suite is `src/test/java/dev/authguard/testgen/ledger/LedgerApiAuthorizationIT.java`.

## Known limits

- **Status codes only.** A check sees who got which status, not what the response contains or what changed in the database. Mass assignment (a 2xx `PATCH /api/me` that also changes the role) passes every check.
- **Generic probes for unlisted endpoints.** The probe body is `{}` and path ids are user A's account. An unlisted endpoint that validates its body answers 400, which fails the probe but proves nothing about access. The `coverage` failure is the reliable signal: someone has to add the endpoint to the policy on purpose.
- **No spoofed inputs.** The personas send only a bearer token. A role check that trusts a client header is not exercised.
- **Spring MVC request mappings only.** Actuator endpoints use a separate handler mapping and are not discovered; functional routes (`RouterFunction`) and WebFlux are not supported.
