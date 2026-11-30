# Developer shortcuts for the Docker Compose stack. `make` lists targets.
.DEFAULT_GOAL := help
COMPOSE := docker compose

.PHONY: help up down logs ps build shell test test-worker eval check audit screenshots migrate revision deploy sandbox-images sandbox-test

help: ## Show available targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

up: ## Build, migrate, then start the healthy stack (http://127.0.0.1:5000)
	$(COMPOSE) build
	$(COMPOSE) up -d --wait postgres redis
	$(MAKE) migrate
	$(COMPOSE) up -d --wait

down: ## Stop the stack, incl. opt-in sandbox services (keeps the database volume)
	$(COMPOSE) --profile sandbox down

logs: ## Follow logs of all services
	$(COMPOSE) logs -f

ps: ## Show service status
	$(COMPOSE) ps

build: ## Rebuild images
	$(COMPOSE) build

shell: ## Open a shell in the web container
	$(COMPOSE) exec web bash

test: ## Run the test suite (incl. DB tests) inside the web container
	$(COMPOSE) run --rm -v ./tests:/app/tests \
		-e TEST_DATABASE_URL=postgresql+psycopg://attacksurf:attacksurf@postgres:5432/attacksurf_test \
		web pytest

test-worker: ## Signup and worker smoke checks against the running stack (needs `make up`)
	$(COMPOSE) run --rm -v ./tests:/app/tests -e RUN_WORKER_TESTS=1 \
		web pytest -m worker --no-cov -p no:cacheprovider tests/e2e

eval: ## AI triage and summary eval sets against the LLM in .env (opt-in: a few real calls, your key)
	RUN_LLM_TESTS=1 uv run pytest tests/eval -m llm_live --no-cov -p no:cacheprovider -v -s

check: ## Run all git hooks (lint, format, layer rules, secrets) locally
	uv run pre-commit run --all-files

audit: ## Run pip-audit against locked dependencies in uv.lock
	@tmp=$$(mktemp) && trap 'rm -f "$$tmp"' EXIT && \
		uv export --frozen --no-hashes --no-emit-project --quiet > "$$tmp" && \
		uvx --from pip-audit==2.10.1 pip-audit -r "$$tmp" --strict --no-deps --disable-pip

screenshots: ## Capture light/dark desktop & mobile UI screenshots into screenshots/latest
	uv run python scripts/capture_screenshots.py --out screenshots/latest

sandbox-images: ## Build the sandbox image(s) and update .sandbox/images.lock (needs Docker)
	./scripts/build-sandbox-images.sh --write-lock .sandbox/images.lock

# Without gVisor: SANDBOX_ALLOW_RUNC=true make sandbox-test
sandbox-test: ## Run the sandbox runtime tests with real containers (needs Docker)
	RUN_SANDBOX_TESTS=1 uv run pytest tests/integration/sandbox -m sandbox_runtime --no-cov

migrate: ## Apply database migrations (alembic upgrade head)
	$(COMPOSE) run --rm web alembic upgrade head

revision: ## New migration from model changes: make revision id=0002 m="add assets"
	@test -n "$(id)" -a -n "$(m)" || { echo 'usage: make revision id=0002 m="add assets"'; exit 1; }
	uv run alembic revision --autogenerate --rev-id $(id) -m "$(m)"

# Production (pull-based CD; see docs/deployment.md). Root-only: the script reads the
# /etc/attacksurf secrets and drives the Docker daemon. attacksurf-deploy.service calls
# scripts/deploy.sh directly, not this target, so the timer never depends on make.
deploy: ## Deploy prod to origin/main (or SHA=<commit>) — needs root
	@test "$$(id -u)" = 0 || { echo "error: deploy must run as root: sudo make deploy$(if $(SHA), SHA=$(SHA),)"; exit 1; }
	./scripts/deploy.sh $(SHA)
