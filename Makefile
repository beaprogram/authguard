# AuthGuard top-level tasks.
# Every recipe sources scripts/env.sh first, so storage locations (SSD or defaults) are always set.
# Targets that belong to later phases fail loudly instead of pretending to work.

ENV := . scripts/env.sh &&
MVN := $(ENV) ./mvnw -B -ntp
SEMGREP_APP := $(ENV) scripts/semgrep.sh scan --config authguard-rules/semgrep --metrics=off --error --quiet app/src/main

.DEFAULT_GOAL := help
.PHONY: help build test check-pins up down logs threat-model flaws flaws-check ground-truth exploits rules rules-test rules-verify authz authz-verify iac-validate demo report bench ci main-scan flaw-gate actionlint clean env colima-start colima-stop colima-status

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

build: ## Compile all modules without running tests
	$(MVN) -DskipTests package

test: check-pins rules-test ## Pins, threat model, ground truth, Semgrep rule tests, all module tests (incl. ArchUnit rules), Semgrep rules on app code, generated docs up to date
	$(ENV) uv run --quiet threat-model/generate.py --check
	$(ENV) uv run --quiet benchmark/ground_truth.py
	$(MVN) verify
	$(SEMGREP_APP)
	$(ENV) uv run --quiet benchmark/report.py --check

flaws: ## Rebuild the local vulnerable and holdout branches from main + benchmark/flaws/*/ patches (never pushed)
	$(ENV) uv run --quiet benchmark/flaws.py build --set vulnerable
	$(ENV) uv run --quiet benchmark/flaws.py build --set holdout

flaws-check: ## Check that every flaw patch still applies on main
	$(ENV) uv run --quiet benchmark/flaws.py check --set vulnerable
	$(ENV) uv run --quiet benchmark/flaws.py check --set holdout

ground-truth: flaws ## Check benchmark/ground-truth.yaml anchors and line numbers against the vulnerable and holdout branches
	$(ENV) uv run --quiet benchmark/ground_truth.py --ref vulnerable --holdout-ref holdout

rules: ## Run AuthGuard rules (ArchUnit + custom Semgrep) on this checkout, without ledger-api's own tests
	@status=0; \
	$(MVN) -pl authguard-rules -am verify -Dauthguard.skipAppTests=true || status=1; \
	$(SEMGREP_APP) || status=1; \
	if [ $$status -ne 0 ]; then echo "AuthGuard rules: FAILED" >&2; else echo "AuthGuard rules: OK"; fi; \
	exit $$status

rules-test: ## Semgrep rule self-tests (each rule fires on its bad examples, stays quiet on the good ones)
	$(ENV) scripts/semgrep.sh --test authguard-rules/semgrep

rules-verify: flaws ## Run the rules on main and on vulnerable (in worktrees); write benchmark/results/rules-verification.*
	$(ENV) uv run --quiet benchmark/verify_rules.py

authz: ## Run the generated authorization checks (policy x endpoints x personas) on this checkout
	$(MVN) -pl authguard-testgen -am verify -Dauthguard.skipAppTests=true

authz-verify: flaws ## Run the generated checks on main and on vulnerable (in worktrees); write benchmark/results/authz-verification.*
	$(ENV) uv run --quiet benchmark/verify_authz.py

exploits: ground-truth ## Exploit tests on main vs vulnerable and main vs holdout (in worktrees); write benchmark/results/exploit-verification*.*
	$(ENV) uv run --quiet benchmark/verify_exploits.py --set vulnerable
	$(ENV) uv run --quiet benchmark/verify_exploits.py --set holdout

threat-model: ## Regenerate the Threat Dragon JSON and threats.md from threat-model/threats.yaml
	$(ENV) uv run --quiet threat-model/generate.py

check-pins: ## Verify Dockerfile and compose.yaml use the digests pinned in images.env
	@scripts/check-pins.sh

up: ## Build and start the local stack (PostgreSQL + ledger-api, dev profile) on 127.0.0.1:8080
	docker compose up -d --build
	@scripts/wait-healthy.sh

down: ## Stop the local stack (keeps the database volume)
	docker compose down

logs: ## Follow ledger-api logs
	docker compose logs -f ledger-api

iac-validate: ## terraform fmt/init/validate on infra/terraform (never plans or applies, needs no AWS account)
	$(ENV) mkdir -p "$$TF_PLUGIN_CACHE_DIR" && cd infra/terraform \
	  && terraform fmt -check -recursive \
	  && terraform init -backend=false -input=false -no-color >/dev/null \
	  && terraform validate -no-color

demo: ## Fresh clone: rerun the benchmark and the scan of main, then check the README results and docs reproduce (FULL=1 adds flaw-gate)
	$(MAKE) bench
	$(MAKE) main-scan
	@if [ -n "$(FULL)" ]; then $(MAKE) flaw-gate; fi
	$(ENV) uv run --quiet benchmark/report.py
	@git --no-pager diff --stat -- docs/false-positives.md; \
	  git diff --quiet -- docs/false-positives.md \
	  || echo "demo: note: docs/false-positives.md lists single findings; ZAP may report an alert on a URL under another HTTP method than last time (D20). Not part of the check."
	@git diff --exit-code -- README.md docs/writeup.md \
	  || { echo "demo: FAILED, the README results or the write-up differ from the committed version (results not reproduced, or local edits)" >&2; exit 1; }
	@echo "demo: OK, the README results tables and the write-up were reproduced from this checkout"

report: ## Regenerate the README results blocks, docs/false-positives.md and docs/writeup.md from benchmark/results/
	$(ENV) uv run --quiet benchmark/report.py

bench: flaws ## Build the flaw branches, run AuthGuard, Semgrep p/default and ZAP on vulnerable and holdout, score them (D17, D18)
	$(ENV) uv run --quiet benchmark/run_tools.py --branch vulnerable
	$(ENV) uv run --quiet benchmark/run_tools.py --branch holdout
	$(ENV) uv run --quiet benchmark/score.py

CI_BASE ?= main
CI_HEAD ?= HEAD
ci: ## Run every CI suite on the committed CI_HEAD (default HEAD) against CI_BASE (default main), then the merge gate (D19)
	@for suite in tests authguard semgrep trivy gitleaks checkov zap; do \
	  $(ENV) uv run --quiet ci/scan.py --suite $$suite --head $(CI_HEAD) --base $(CI_BASE) --out ci-out; \
	done; $(ENV) uv run --quiet ci/gate.py --results ci-out --head $(CI_HEAD) --base $(CI_BASE)

main-scan: ## Full scan of main without a base (as the weekly CI run), then benchmark/results/main-findings.* (D20)
	@for suite in tests authguard semgrep trivy gitleaks checkov zap; do \
	  $(ENV) uv run --quiet ci/scan.py --suite $$suite --head main --base "" --out ci-out-main; \
	done; $(ENV) uv run --quiet ci/gate.py --results ci-out-main --head main; \
	$(ENV) uv run --quiet ci/main_findings.py --results ci-out-main

flaw-gate: ## One simulated pull request per planted flaw through every CI suite and the gate; write benchmark/results/flaw-gate.*
	$(ENV) uv run --quiet ci/flaw_gate.py

actionlint: ## Lint .github/workflows with the pinned actionlint image
	@docker run --rm --network none -v "$$PWD":/repo:ro -w /repo $$(grep -E '^ACTIONLINT_IMAGE=' images.env | cut -d= -f2-) -color

clean: ## Remove build output
	$(MVN) clean

env: ## Show where caches, the Colima VM and Maven files are stored
	@$(ENV) env | grep -E '^(AUTHGUARD_|COLIMA_|DOCKER_HOST|TESTCONTAINERS_|MAVEN_USER_HOME|MAVEN_ARGS|TF_|UV_|PIP_|TRIVY_|SEMGREP_|ZAP_)' | sort

colima-start: ## Start the authguard Colima VM (SSD-backed)
	scripts/colima.sh start

colima-stop: ## Stop the authguard Colima VM
	scripts/colima.sh stop

colima-status: ## Show the authguard Colima VM and active Docker context
	scripts/colima.sh status
