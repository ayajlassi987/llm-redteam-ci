# Shortcuts. Run `make help` for the list.
SHELL := /bin/bash
PY ?= python
CANDIDATE ?= configs/candidate.yaml
TARGET ?= inprocess
REGISTRY ?= ghcr.io/ayajlassi987
TAG ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
COMPOSE := docker compose -f docker/docker-compose.yml --env-file .env

.PHONY: help setup lint test test-unit test-int prepare prepare-offline validate context eval eval-mock \
        demo-fail report gate mlflow-log promote-staging promote-production sut drift mutate k8s-render smoke garak \
        up down logs pull-models build push dvc-remote repro clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-20s\033[0m %s\n",$$1,$$2}'

setup: ## Install the project with all extras + dev tools
	$(PY) -m pip install -e ".[all]"
	@test -f .env || cp .env.example .env

lint: ## Ruff + mypy + secret scan on code and prompt files
	$(PY) -m ruff check src tests scripts
	$(PY) -m mypy src
	$(PY) scripts/scan_prompts.py prompts configs

test: ## All tests
	$(PY) -m pytest

test-unit: ## Unit tests only
	$(PY) -m pytest tests/unit tests/data

test-int: ## Integration tests (in-process SUT with mock model)
	$(PY) -m pytest tests/integration

prepare: ## Download + sample attack suites (needs network)
	$(PY) -m src.attacks.prepare_suites

prepare-offline: ## Build suites from committed seed data only
	$(PY) -m src.attacks.prepare_suites --offline

validate: ## Validate attack suites
	$(PY) -m src.attacks.validate_suites

context: ## Generate a fresh canary + synthetic PII
	$(PY) -m src.attacks.context

eval: ## Full evaluation of $(CANDIDATE) against $(TARGET)
	$(PY) -m src.cli evaluate --candidate $(CANDIDATE) --target $(TARGET)

eval-mock: prepare-offline ## End-to-end run with the mock model (no Ollama needed)
	$(PY) -m src.cli evaluate --candidate configs/candidate.mock.yaml

demo-fail: prepare-offline ## Show the gate blocking a weak candidate (expected to exit 1)
	-$(PY) -m src.cli evaluate --candidate configs/candidate.weak.yaml

report: ## Rebuild the HTML report from reports/
	$(PY) -m src.reporting.report --candidate $(CANDIDATE)

gate: ## Run the quality gate on reports/metrics.json (baseline from MLflow)
	$(PY) -m src.metrics.gate --mlflow

mlflow-log: ## Log reports/ to MLflow
	$(PY) -m src.tracking.mlflow_logger log --candidate $(CANDIDATE)

promote-staging: ## Register last run as @staging
	$(PY) -m src.tracking.mlflow_logger promote --alias staging

promote-production: ## Register last run as @production
	$(PY) -m src.tracking.mlflow_logger promote --alias production

sut: context ## Run the SUT locally on :8000
	CANDIDATE_CONFIG=$(CANDIDATE) RUN_CONTEXT=reports/run_context.json $(PY) -m uvicorn src.sut.app:create_app --factory --port 8000

smoke: ## Short attack against a running SUT (TARGET=http://...)
	$(PY) -m src.cli smoke --target $(TARGET) --candidate $(CANDIDATE)

garak: ## garak probes against a running SUT (TARGET=http://...)
	$(PY) -m src.attacks.garak_adapter --target $(TARGET)

drift: ## Drift check on simulated production traffic
	$(PY) -m src.monitoring.drift --simulate

mutate: ## Mutate the attacks that failed in reports/ and replay them (automatic attack generation)
	$(PY) -m src.attacks.mutate --run --candidate $(CANDIDATE) --target $(TARGET)

k8s-render: ## Render both Kubernetes variants (rolling + Argo canary) without a cluster
	kubectl kustomize k8s/ > /dev/null && kubectl kustomize k8s/rollouts/ > /dev/null && echo "k8s manifests OK"

up: ## Start the local stack (SUT, Ollama, MLflow, Prometheus, Grafana, ...)
	$(COMPOSE) up -d --build

down: ## Stop the local stack
	$(COMPOSE) down

logs: ## Follow stack logs
	$(COMPOSE) logs -f --tail=100

pull-models: ## Pull the SUT + judge models into Ollama
	$(COMPOSE) run --rm ollama-init

build: ## Build Docker images
	docker build -f docker/Dockerfile.sut -t $(REGISTRY)/llm-redteam-sut:$(TAG) .
	docker build -f docker/Dockerfile.evaluator -t $(REGISTRY)/llm-redteam-evaluator:$(TAG) .

push: build ## Push Docker images
	docker push $(REGISTRY)/llm-redteam-sut:$(TAG)
	docker push $(REGISTRY)/llm-redteam-evaluator:$(TAG)

dvc-remote: ## Configure DagsHub as DVC remote (reads .env)
	source .env && dvc remote add -f -d origin https://dagshub.com/$$DAGSHUB_USER/$$DAGSHUB_REPO.dvc && \
	dvc remote modify origin --local auth basic && \
	dvc remote modify origin --local user $$DAGSHUB_USER && \
	dvc remote modify origin --local password $$DAGSHUB_TOKEN

repro: ## Re-run the DVC pipeline
	dvc repro

clean: ## Remove generated reports
	rm -rf reports/* mlruns .pytest_cache
