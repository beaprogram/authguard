# authguard-rules

AuthGuard's security architecture rules for broken access control, as code. Two parts:

- **ArchUnit rules** (`src/main/java/dev/authguard/rules`), checked against compiled classes. The rule library is generic and depends only on ArchUnit; an `AuthGuardConfig` names the application's own classes (for ledger-api: `src/test/java/dev/authguard/rules/ledger/LedgerApiAuthGuardConfig.java`).
- **Semgrep rules** (`semgrep/`), for source patterns bytecode does not show. Run offline in the pinned Semgrep image (`scripts/semgrep.sh`).

Each rule has a test that proves it fires on a bad example and stays quiet on a good one: `AuthGuardRulesTest` with the fixture apps in `src/test/java/dev/authguard/rules/fixtures/{good,bad}`, and one `<rule>.java` file per Semgrep rule with `ruleid:` / `ok:` annotations.

```sh
make rules          # ArchUnit + Semgrep rules on this checkout; fails on any finding
make rules-test     # Semgrep rule self-tests (ArchUnit self-tests run in make test / make rules)
make rules-verify   # main must be clean, vulnerable must fail; writes benchmark/results/rules-verification.*
```

Results per branch: [benchmark/results/rules-verification.md](../benchmark/results/rules-verification.md). Design decisions: [docs/decisions.md, D14](../docs/decisions.md).

## ArchUnit rules

| Id | Convention | Why |
|----|------------|-----|
| AG-ARCH-01 | Every `@Controller` handler method (anything meta-annotated with `@RequestMapping`) carries an authorization annotation (`@PreAuthorize`, `@PostAuthorize`, `@Secured`, `@RolesAllowed`, `@PermitAll`, `@DenyAll`), on the method or its class, or is on the config's explicit allowlist. | An endpoint without an explicit decision gets whatever the URL rules happen to allow (CWE-862). |
| AG-ARCH-02 | Controllers never depend on Spring Data repositories, `@Repository` classes, `EntityManager` or JDBC templates. | Ownership checks live in services; a controller that queries data itself skips them (CWE-639). |
| AG-ARCH-03 | Only the configured JWT class uses token decoding or validation types (`NimbusJwtDecoder`, `JwtDecoder`, token validators, Nimbus parsers and verifiers), and it defines the `JwtDecoder`. | A second, quietly weaker token check is how signature, issuer or audience checks get bypassed (CWE-287). |
| AG-ARCH-04 | No code sets up shared-secret token verification (`NimbusJwtDecoder.withSecretKey`, `new MACVerifier`). | With a shared secret, whoever holds or extracts it can mint tokens with any role (CWE-321, CWE-798). |
| AG-ARCH-05 | A method that reads through an owned repository must call the ownership guard, be admin-only (`@PreAuthorize("hasRole('ADMIN')")`, `@Secured("ROLE_ADMIN")`, `@RolesAllowed("ADMIN")`), or carry the exemption annotation with a non-blank reason. Owner-scoped queries (name contains `Owner` or `Owned`) and writes (`save*`, `flush`) are not reads by id. Calls inside lambda bodies and method references count. | A lookup by a request-supplied id without an ownership check is an IDOR (CWE-639). |
| AG-ARCH-06 | A handler that binds a request body (`@RequestBody`, `@ModelAttribute`) with a privileged field (a configured type such as `Role`, or a name such as `role`, `roles`, `admin`, `ownerId`) must be admin-only. | Binding a role or owner from a user's request lets the user set it (mass assignment, CWE-915). |
| AG-ARCH-07 | Every method with the exemption annotation is listed, with the identical reason, in the reviewed allowlist file ([config/ledger-api/ownership-exemptions.txt](config/ledger-api/ownership-exemptions.txt)). Entries that no longer match an exempt method also fail (`LedgerApiRulesTest.exemptionAllowlistHasNoStaleEntries`). | Without it, AG-ARCH-05 can be silenced by adding an annotation; an exemption is a hole in the ownership check and must be a deliberate, reviewed change (CWE-639, CWE-863). |

A configuration that names a class that does not exist fails `LedgerApiRulesTest.configuredClassesExist`, and ArchUnit refuses to pass a rule that checked no classes, so a typo cannot make a rule pass silently.

### The ownership convention in ledger-api

`service/OwnershipGuard` turns "account id from the request" into "account the caller owns" (decisions D7). Methods that read owned data without it on purpose are marked `@OwnershipExempt("reason")` (`service/OwnershipExempt.java`, kept in the class file only). On `main` there are four, each with its reason in the code: `AccountService.create`, `UserService.me`, `TransactionService.lockDestination` and `DevTokenService.login`. The same four are listed in [config/ledger-api/ownership-exemptions.txt](config/ledger-api/ownership-exemptions.txt). A new exemption, or a changed reason, fails AG-ARCH-07 until that file is changed on purpose, so every exception to the convention passes through a reviewed change of one file.

## Semgrep rules

| Id | File | Finds |
|----|------|-------|
| AG-SEM-01 | `sql-built-by-concatenation.yaml` | Method input flowing (taint, within one method) into the SQL text of `createNativeQuery`, `createQuery`, JDBC `query*`/`update`/`execute`, `prepareStatement` and similar (CWE-89). |
| AG-SEM-02 | `role-from-request-header.yaml` | Reading a request header whose name suggests role, user id, tenant, scope or permission, via `getHeader` or `@RequestHeader` (CWE-807). |
| AG-SEM-03 | `hardcoded-jwt-secret.yaml` | HMAC key material for tokens from a string literal or a `final` string field (`new SecretKeySpec(...)`, `MACSigner`, `MACVerifier`, jjwt and auth0 forms) (CWE-798, CWE-321). |
| AG-SEM-04 | `jwt-validator-without-audience.yaml` | A `DelegatingOAuth2TokenValidator` without an audience validator, or a decoder set to `JwtValidators.createDefault()` / `createDefaultWithIssuer(...)` (CWE-287). |
| AG-SEM-05 | `stack-trace-in-response.yaml` | Stack traces or exception class names turned into text inside controllers and controller advice (CWE-209). |

## Known limits

These are deliberate scope limits or blind spots, listed so results are read correctly:

- AG-ARCH-01 checks that a decision exists, not that it is right; `@PermitAll` on a private endpoint passes. The generated authorization tests (Phase 4) check outcomes.
- AG-ARCH-05 trusts the `Owner`/`Owned` naming for owner-scoped queries and cannot see which id is passed. A method that calls the guard for one id and loads another id without it passes. An admin-only annotation on a method called through `this` counts here but is not enforced by Spring at runtime.
- AG-ARCH-06 looks one level deep into the body type and relies on the configured type and name list.
- AG-SEM-01 taint is intraprocedural: SQL assembled across methods is missed. AG-SEM-03 sees literals and `final` fields in the same class only. AG-SEM-04 recognizes the validator forms listed in the rule. AG-SEM-02 depends on header naming.
- Out of scope for these rules: vulnerable dependencies, secrets in configuration files, Dockerfile and Terraform settings, and missing rate limiting. Phases 5 and 6 cover the first four with Trivy, Gitleaks and Checkov.
