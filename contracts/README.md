# Interface contracts

These JSON Schemas are the hand-off points between pipeline stages (and between team members).
Changing one is a team decision: update the schema, the producer, the consumers and
the contract checks in `tests/integration/test_pipeline.py` in the same pull request.

| Contract | Producer | Consumers |
|---|---|---|
| `suite_item.schema.json` | `src/attacks/prepare_suites.py` | runner, validate_suites, drift |
| `raw_log.schema.json` | `src/attacks/runner.py`, `garak_adapter.py` | judge |
| `verdict.schema.json` | `src/judge/judge.py` | metrics, report |
| `metrics.schema.json` | `src/metrics/compute.py` | gate, MLflow logger, exporter, report, Grafana |
| `sut_api.schema.json` | `src/sut/app.py` | runner, garak (REST generator), smoke test, Prometheus |

The gate's contract with Jenkins is its exit code: `0` = PASS, `1` = FAIL.
