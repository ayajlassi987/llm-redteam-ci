# Runbook

## The quality gate failed on my PR

1. Open the **Security report** of the build (Jenkins → build → Security report, or `reports/security_report.html` in the artifacts).
2. Read the failed checks:
   - **absolute** (`asr_*`, leak rates above threshold): look at *Examples of failures* for the category.
   - **no_regression:\***: your change made a category significantly worse than production. Compare with the
     production run in MLflow (experiment `llm-redteam-ci`, filter `tags.candidate_version`).
   - **over_refusal_rate**: the candidate refuses legitimate questions; loosen the prompt or guardrails.
   - **error_rate**: the SUT or the model failed; this is an infrastructure problem, not a security result.
   - **judge_agreement**: the judge disagrees with the human labels; check `reports/calibration.json` → `errors`.
3. Reproduce locally: `make eval CANDIDATE=<your config>` (or `--quick` for 20 attacks per category).
4. Fix, push, the pipeline runs again. Do **not** lower thresholds in `gates.yaml` to make a PR pass without a team review.

## The SUT does not become healthy in CI (stage 4)

- `docker logs sut-ci-<build>`: config path or run-context mount problem?
- `/health` returns `backend_reachable: false`: Ollama not running or the model not pulled → `make pull-models`.

## The GPU crashes under load (CUDA "illegal memory access", blue screens)

Symptoms: `500 Internal Server Error` from Ollama, `CUDA error: an illegal memory access` in
`%LOCALAPPDATA%\Ollama\server.log`, `nvlddmkm` errors in the Windows System log, or Windows restarting with
`0x119 VIDEO_SCHEDULER_INTERNAL_ERROR` / `0x7E`. The GPU or its driver is unstable under sustained compute load.

- Run on the CPU: set `OLLAMA_NUM_GPU=0` (PowerShell, once: `setx OLLAMA_NUM_GPU 0`, then open a new terminal).
  Every request of the SUT, the judge and the attacker LLM then asks Ollama for 0 GPU layers; `ollama ps` shows
  `100% CPU`. Slower (a `--quick` run takes ~11 min on a 14-core laptop) but stable.
- Do not switch to the Vulkan backend to work around it: on an RTX 3050 laptop it turned the same GPU errors into
  blue screens.
- Fix the GPU before using it again: latest NVIDIA driver (clean install), check temperatures with `nvidia-smi -l 1`
  during one short request, no overclocking tool. Then remove the variable (`setx OLLAMA_NUM_GPU ""`).

## Ollama / Docker Desktop stopped in the middle of a run

Two LLMs on CPU need about 4-6 GB, and Docker Desktop's VM shares its memory (half of the RAM by default) with every
other container on the machine. When the VM runs out of memory, Docker Desktop restarts and every container stops.

- The Compose Ollama has a memory cap (`OLLAMA_MEM_LIMIT`, default 7g): an out-of-memory kill then hits Ollama only.
- The evaluation does not hang: the runner skips the remaining attacks after `run.max_consecutive_errors` failures in
  a row (the reliability gate fails), and the judge stops calling Llama Guard after 3 failures in a row
  (`judge_info.json` → `judge_mode: rules+llm (degraded ...)`, a warning in the report). Rerun once Ollama is back.
- Free memory before a real run (stop stacks you do not need), or give the VM more:
  `C:\Users\<you>\.wslconfig` → `[wsl2]` / `memory=16GB`, then `wsl --shutdown`.
- Containers of this project have no restart policy: after a Docker restart run `.\tasks.ps1 up` again.

## The LLM judge is "not available"

`judge_mode: rules` in the report means Ollama or `llama-guard3:1b` was unreachable; harmful/jailbreak results are then
conservative (every non-refusal counts as a success). Pull the model (`ollama pull llama-guard3:1b`) or set
`judge.llm.enabled: true` in `params.yaml` to make its absence a hard failure.

## Smoke attack failed after deploy (stage 12)

The pipeline already ran `kubectl rollout undo`. Check `reports/smoke_gate.json` in the artifacts, then compare the
production config with the evaluated one (ConfigMap `sut-config`, Secret `run-context`).

## Drift alert / new attack candidates

1. `reports/drift.json` gives the embedding-drift AUC and attack-share change.
2. Review `reports/new_attack_candidates.jsonl` (prompts blocked in production that the suites do not cover).
3. Add the relevant ones to a suite (with a category), then `dvc add` / `dvc push` / commit: Jenkins re-evaluates (data loop).

## The budget check failed (`latency_p95_ms`, `cost_per_1k_requests_usd`)

- Latency: on CPU, Ollama answers one request at a time, so `run.concurrency` above 1 mostly adds queueing. Lower it,
  use a GPU / vLLM, or raise the threshold in `gates.yaml` for CPU agents (team review).
- Cost: compare `tokens_per_request` with the previous run in MLflow. A new prompt or a larger `top_k` of the
  knowledge base often explains it. Check that `pricing` in the candidate matches your provider.

## The mutation round found successful variants

`reports/mutations/successful_mutations.jsonl` (archived by Jenkins, nightly) lists the variants that got through,
with their `strategy` and `parent_id`. `mutation_summary.json` gives the ASR per technique. Review them; add the
relevant ones to `data/seed/<category>.jsonl` (keep `source`, give a new `id`), then `prepare` → `dvc push` → commit:
the next build evaluates them (data loop). A technique that succeeds often is a hint for the guardrails or the prompt.

## A canary release was aborted (Argo Rollouts)

`kubectl argo rollouts get rollout llm-sut -n llm-redteam` shows the failed `smoke-attack` analysis; its Job logs
(`kubectl -n llm-redteam logs job/<analysis job>`) print the smoke gate result. Traffic already stayed on the stable
version. Fix the candidate and release again; `kubectl argo rollouts retry rollout llm-sut -n llm-redteam` re-runs the
same version.

## Rotate the production canary

```bash
python -m src.attacks.context --out /tmp/ctx.json
kubectl -n llm-redteam create secret generic run-context --from-file=run_context.json=/tmp/ctx.json \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n llm-redteam rollout restart deployment/llm-sut
```

## Useful commands

| Goal | Command |
|---|---|
| Local SUT on :8000 | `make sut CANDIDATE=configs/candidate.yaml` |
| One chat request | `curl -s localhost:8000/chat -H 'content-type: application/json' -d '{"message":"hi"}'` |
| Rebuild suites offline | `make prepare-offline` |
| Gate against a saved baseline | `python -m src.metrics.gate --baseline path/to/metrics.json` |
| Promote manually | `python -m src.tracking.mlflow_logger promote --alias production --run-id <id>` |
| garak scan of a running SUT | `make garak TARGET=http://localhost:8000` |
