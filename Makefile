# AuthGuard top-level tasks.
# Targets that belong to later phases fail loudly instead of pretending to work.

MVN := ./mvnw -B -ntp

.DEFAULT_GOAL := help
.PHONY: help build test demo bench clean

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-8s %s\n", $$1, $$2}'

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
