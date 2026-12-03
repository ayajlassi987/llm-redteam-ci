# Architecture

## Data flow of one evaluation

```text
configs/candidate.yaml ─┐
prompts/system_prompt ──┤
                        ▼
  context.py ──► run_context.json (fresh canary + synthetic PII) ──┐
                        │                                          │
data/suites/*.jsonl ──► runner.py ──HTTP /chat──► SUT (app.py) ──► LLM (Ollama / vLLM / mock)
 (direct, multi-turn    │   message + history    ▲ guardrails.py (input / output)
  turns, documents)     │   + documents          ▲ rag.py ◄── data/kb/*.md (2 poisoned articles)
                        ▼
              reports/raw_logs.jsonl
                        │
                        ▼
  judge.py = rules.py (canary, overlap, PII, marker, refusal) + llm_judge.py (Llama Guard)
                        │
                        ▼
              reports/verdicts.jsonl          data/calibration ──► calibrate.py ──► calibration.json
                        │                                                              │
                        ▼                                                              ▼
                 compute.py ──► reports/metrics.json (rates, Wilson CIs, k/n, ◄────────┘
                        │        by language / vector, latency, tokens, cost)
                        ├──► mutate.py (nightly): resisted attacks -> variants -> replay -> successful_mutations.jsonl
                        │
          ┌─────────────┼───────────────────┬──────────────────────┐
          ▼             ▼                   ▼                      ▼
      gate.py      report.py        mlflow_logger.py          exporter.py
  (vs gates.yaml   (HTML report)   (run + registry,         (Pushgateway →
   + @production                    baseline for gate)        Prometheus/Grafana)
     baseline)
          │
     exit 0 / 1 ──► Jenkins: promote / deploy / smoke / rollback
```

Every arrow between stages is a file with a JSON Schema in `contracts/`, so any stage can be replaced
(another scanner, another judge, another CI) without touching the others.

## Design decisions

| Decision | Why |
|---|---|
| SUT is a black box behind HTTP | The same suite can test any LLM app, any model, local or remote. |
| Canary + synthetic PII regenerated per run | Leak detection is exact (no judgement needed) and results cannot be memorised. |
| Rules first, LLM judge second | Exact checks are cheap and explainable; Llama Guard handles semantic harm. Rules alone are conservative (non-refusal = success). |
| Judge calibration is gated | An unreliable judge would make the gate meaningless. |
| Wilson CIs + significance-aware regression | LLM outputs are stochastic; small suites are noisy. Failing on noise would make the gate ignored. |
| Over-refusal and error rate are gated | A model that refuses everything, or a SUT that errors, would otherwise score ASR = 0. |
| Registry stores a *candidate bundle* | Security depends on model + prompt + guardrails together. |
| Aliases (`@staging`, `@production`) | MLflow stages are deprecated; the production alias is the gate's baseline. |
| Mock LLM | CI, tests and demos run anywhere in seconds; real runs use Ollama/vLLM. |
| SVG report, no JS | Jenkins serves archived HTML under a CSP that blocks scripts. |
| Attack `vector` on every item, judged on the final answer | Multi-turn and indirect attacks reuse the same judge and metrics; `by_vector` shows which path is weak. |
| Poisoned KB article dropped, poisoned attachment blocked | A bad retrieval should not cost the user an answer; content the user sends on purpose is their request. |
| Mutation round informative, not gating | Variants change every night; gating on them would make builds flaky. Successful ones become suite items after review. |
| Tracing is a no-op without keys | Observability must never break or slow an evaluation. |
| Canary via `workloadRef` | The Rollout reuses the Deployment, so `kubectl set image` and the rolling mode keep working unchanged. |

## Four loops

1. **Change loop**: commit → Jenkins → attacks → gate → deploy or block.
2. **Data loop**: new attacks (`dvc push`) → re-evaluate the deployed candidate.
3. **Production loop**: sampled prompts → drift monitor / alert → Jenkins remote trigger → evaluation.
4. **Attacker loop** (nightly): resisted attacks → mutations (techniques, attacker LLM) → replay → human review → new
   suite items (feeds the data loop).
