<!-- Template for docs/writeup.md. benchmark/report.py fills each placeholder in double braces from benchmark/results/ (no number is typed by hand) and checks the length (800 to 1,200 words). -->
# What standard scanners miss about access control, and how architecture rules catch it

## Results first

I planted {{planted_v}} security flaws in a small Spring Boot banking API ("ledger-api"), {{ac_v}} of them broken access control, and ran three tools against them: Semgrep with its public default rules, OWASP ZAP (baseline plus API scan, logged in as a normal user), and AuthGuard, a set of architecture rules and generated authorization tests I wrote for this codebase. Then I froze AuthGuard, chose {{planted_h}} more access-control flaws and planted them without opening or changing any rule. Whoever writes the rules knows them, so this holdout set is the closer thing to an honest test.

| | Original set | Holdout set |
|---|---|---|
| AuthGuard | {{ag_v}} of {{planted_v}} | {{ag_h}} of {{planted_h}} |
| Semgrep, default rules | {{sg_v}} of {{planted_v}} | {{sg_h}} of {{planted_h}} |
| ZAP, baseline plus API | {{zap_v}} of {{planted_v}} | {{zap_h}} of {{planted_h}} |
| False positives (AuthGuard / Semgrep / ZAP) | {{ag_fp_v}} / {{sg_fp_v}} / {{zap_fp_v}} | {{ag_fp_h}} / {{sg_fp_h}} / {{zap_fp_h}} |

The scoring rule was written before any score existed: a finding counts only at the flaw's class and method, or its endpoint, and only with a related CWE. AuthGuard's generated tests count only when they prove access, meaning a 2xx response for a caller who should have been refused. Of the {{ac_v}} access-control flaws in the original set, AuthGuard caught {{ag_ac_v}}, Semgrep {{sg_ac_v}} and ZAP {{zap_ac_v}}.

In CI, every flaw was also sent through the full pipeline as its own pull request. The merge gate blocked {{gate_blocked}} of {{gate_total}}. The pipeline takes {{pipeline_time}} on GitHub from start to gate decision.

## Why the standard tools miss it

Semgrep and ZAP are good at what they are built for. Both found the planted SQL injection, Semgrep in the source and ZAP at runtime. Both look for things that are wrong in themselves: a string concatenated into a query, a header missing from a response. Broken access control is usually not wrong in itself. The code that leaks another customer's account is ordinary, well-formed code that forgot to ask one question: does this caller own this record? Nothing in a single line or a single HTTP response says the question was skipped. You only see it by comparing what the code does with what it should do for a particular user.

Two misses show this in detail.

### Miss 1: an account readable by anyone who guesses its id

The first planted flaw replaces the account lookup in `AccountService` with a plain `findById`. Before, the service loaded the account through an ownership guard that returns 404 to anyone but the owner. After, any logged-in user can read any account by number.

Semgrep sees a repository call, which is what services do. ZAP, logged in as one user, requests that user's own accounts and gets clean 200 responses; it has no second user to compare with, and a 200 for a valid id looks like success. The only ZAP finding on that endpoint was a missing Cross-Origin-Resource-Policy header, which is unrelated and was not counted.

AuthGuard caught it twice. An ArchUnit rule says owned data may only be loaded through `OwnershipGuard`; the new `findById` broke that rule at build time, at the exact method. Separately, the generated test logged in as a second user, requested the first user's account and got 200 where the policy says 403 or 404. That is proof of access, not a pattern match.

### Miss 2: the same admin action, through a different verb

The holdout set had a subtler one. An admin endpoint changes a user's role. The flaw adds a PUT handler with `@PreAuthorize("hasRole('ADMIN')")`, narrows the admin URL rule to GET and PUT, drops the admin check from the service method, and lets the old PATCH handler call the new PUT method. Every change looks like a tidy-up. But in Spring, a call from one method to another in the same class skips the proxy that enforces `@PreAuthorize`, so the PATCH path ends up with no check at all.

Neither standard tool reported anything on that endpoint. Semgrep has no rule that knows two handlers form one action, and ZAP, as a normal user, has no reason to try an admin role change with an unusual verb.

AuthGuard caught it without having seen it before. An ArchUnit rule requires every endpoint method to declare its authorization, and the PATCH handler declared none. The generated test sent the PATCH as a normal user and got 200. Both checks are generic: they encode "every endpoint states who may call it" and "try every endpoint as every persona", not this flaw.

## What AuthGuard missed, and what it costs

AuthGuard is not a scanner replacement. Against the strict rule it missed {{ag_missed_n}} flaws. Several are not its job: {{ag_missed_other}} are a weak signing secret, a vulnerable dependency, a committed key, a root container, a public bucket and a missing login rate limit, which belong to Trivy, Gitleaks, Checkov and plain review. The pipeline runs those scanners next to it.

The access-control misses matter more: {{ag_missed_ac}}. Mass assignment of the role field has no rule at all. Two flaws add a new endpoint; the generator flagged each one as missing from the policy, but a policy gap is not proof of access, so the headline does not count it. The worst miss is in the holdout set: a transaction response includes the other party's email address. The caller may see the transaction and gets 200, so a test that checks only status codes passes. No tool caught it, and in the pipeline only the exploit test written for it blocked it. Data-level leaks need response assertions, not just authorization matrices.

The false positives need a careful reading too. Counting every part of AuthGuard, not only the headline, it has {{ag_fp_total}} strict false positives across both sets. {{ag_fp_second_location}} of them are planted flaws reported one place away from where the ground truth puts them, for example at the method that uses a hard-coded secret instead of the constant that holds it. Counting every place a flaw's patch touches, the original set's headline false positives drop from {{ag_fp_v}} to {{ag_sens_fp_v}}. The strict numbers stay the headline, and every false positive is listed with its reason in `docs/false-positives.md`.

The rules also cost something to write. They encode this codebase's design: one ownership guard, one JWT configuration class, controllers that never touch repositories. A team without such conventions has nothing to encode yet. That is the real lesson: architecture rules work when the architecture is explicit enough to be checked.

## In plain English

Most security scanners look for code that is broken on its own, like a lock that is missing. Many real breaches come from doors that have a lock but never ask for the key, so the scanner sees nothing wrong. AuthGuard writes down the house rules ("every door must ask who you are", "only owners may open their own boxes") and then checks two things automatically on every change: that the code follows those rules, and that a second test user really is turned away from the first user's data. In this experiment that caught most of the access-control mistakes the standard tools missed, including ones planted after the rules were frozen. It did not catch everything: a page that showed someone's email to a person allowed to see the rest of the page slipped through every automated check.
