# Team organisation (4 people, parallel work)

## Ownership

| Member | Role | Owns |
|---|---|---|
| **S1** | Data engineer | `src/attacks/prepare_suites.py`, `validate_suites.py`, `data/seed`, `data/calibration`, `data/kb`, `dvc.yaml`, `params.yaml`, `src/monitoring/drift.py`, `docs/threat-model.md` |
| **S2** | LLM / security engineer | `src/sut/` (app, LLM clients, guardrails), `src/attacks/context.py`, `runner.py`, `mutate.py`, `garak_adapter.py`, `prompts/` |
| **S3** | Evaluation engineer | `src/judge/`, `src/metrics/`, `configs/gates.yaml`, `src/tracking/` (MLflow, Langfuse tracing), `src/reporting/` |
| **S4** | DevOps / MLOps engineer | `Jenkinsfile`, `docker/`, `k8s/` (incl. Argo Rollouts), `monitoring/`, `src/monitoring/exporter.py`, `Makefile`, `scripts/` |

Each member writes the tests and the README section for what they own.

## Working in parallel

1. **Contracts first** (`contracts/`): the files exchanged between stages are fixed by JSON Schemas, so nobody waits
   for anybody else's code.
2. **Develop against fakes**: S2 uses the seed suites, S3 uses hand-written `raw_logs` fixtures, S4 uses the mock
   candidate (`configs/candidate.mock.yaml`), which runs the full chain in seconds without a model.
3. **Separate folders** → almost no merge conflicts. Shared files (`pyproject.toml`, `README.md`, `contracts/`)
   change only after a team discussion.
4. **One branch per feature** (`feat/s2-canary`, `feat/s3-wilson`…), PR reviewed by another member,
   `make lint test` green, merge at least every 2-3 days.
5. **Weekly integration**: run `make eval` on the real model together, note what breaks.

## Suggested plan (4 sprints)

| Sprint | S1 | S2 | S3 | S4 |
|---|---|---|---|---|
| 1 Foundations | seed suites, DVC + DagsHub | SUT + canary + mock | rules judge | docker-compose, repo CI skeleton |
| 2 Working chain | public datasets, validation | runner, guardrails | metrics + Wilson, gate | Jenkins on the mock |
| 3 Automation | calibration set | garak adapter, Ollama/vLLM | Llama Guard, MLflow, report | Jenkins on the real model, registry |
| 4 Production + demo | drift + trigger | prompt v2 hardening | threshold calibration | Kubernetes, Grafana, rollback, demo |

**Demo script:** push a weak prompt → gate FAIL (build red, report shows leaks) → push the hardened prompt →
gate PASS → deploy → smoke attack → Grafana shows the new version; simulate drift → a new evaluation starts.
