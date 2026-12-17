# AuthGuard top-level tasks.
# Every recipe sources scripts/env.sh first, so storage locations (SSD or defaults) are always set.
# Targets that belong to later phases fail loudly instead of pretending to work.

ENV := . scripts/env.sh &&
MVN := $(ENV) ./mvnw -B -ntp

.DEFAULT_GOAL := help
.PHONY: help build test demo bench clean env colima-start colima-stop colima-status

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

build: ## Compile all modules without running tests
	$(MVN) -DskipTests package

test: ## Build and run every module's tests
	$(MVN) verify

demo: ## Start the stack and reproduce the results table (Phase 5+)
	@echo "make demo is not implemented yet (planned for Phase 5)." >&2; exit 1

bench: ## Run all scanners on the vulnerable branch and score them (Phase 5)
	@echo "make bench is not implemented yet (planned for Phase 5)." >&2; exit 1

clean: ## Remove build output
	$(MVN) clean

env: ## Show where caches, the Colima VM and Maven files are stored
	@$(ENV) env | grep -E '^(AUTHGUARD_|COLIMA_|MAVEN_USER_HOME|MAVEN_ARGS|UV_|PIP_|TRIVY_|SEMGREP_|ZAP_)' | sort

colima-start: ## Start the authguard Colima VM (SSD-backed)
	scripts/colima.sh start

colima-stop: ## Stop the authguard Colima VM
	scripts/colima.sh stop

colima-status: ## Show the authguard Colima VM and active Docker context
	scripts/colima.sh status
