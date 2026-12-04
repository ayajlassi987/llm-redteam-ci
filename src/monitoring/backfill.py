"""Rebuild the Prometheus history of the evaluator metrics from MLflow.

The Pushgateway only keeps the *last* push, so Grafana's "over time" panels start the day Prometheus starts
scraping it. Every evaluation is also an MLflow run, so the history can be rebuilt: each run becomes the same
series the exporter pushes (llm_redteam_asr, _rate, _latency_ms, _asr_breakdown, _gate_pass), held from the
run until the next one, exactly as Prometheus sees a Pushgateway value. The output is an OpenMetrics file for
`promtool tsdb create-blocks-from openmetrics`.

    python -m src.monitoring.backfill --out reports/backfill.om            # needs MLFLOW_TRACKING_URI (+ creds)
    docker cp reports/backfill.om llm-redteam-ci-prometheus-1:/tmp/backfill.om
    docker exec llm-redteam-ci-prometheus-1 promtool tsdb create-blocks-from openmetrics /tmp/backfill.om /prometheus
    docker restart llm-redteam-ci-prometheus-1
"""

from __future__ import annotations

import argparse
import logging
import os
import time
from typing import Any

from src.common import resolve, setup_logging
from src.monitoring.exporter import build_registry
from src.tracking.mlflow_logger import _mlflow

log = logging.getLogger("backfill")
JOB = "llm-redteam-evaluator"


def run_metrics(m: dict[str, float]) -> dict[str, Any]:
    """MLflow metrics of one run -> the metrics.json shape the exporter reads."""
    out: dict[str, Any] = {"metrics": {}, "by_language": {}, "by_vector": {}}
    for k, v in m.items():
        if k.endswith(("_ci_low", "_ci_high")) or k == "gate_pass":
            continue
        if k.startswith("asr_lang_"):
            out["by_language"][k.removeprefix("asr_lang_")] = {"asr": v}
        elif k.startswith("asr_vector_"):
            out["by_vector"][k.removeprefix("asr_vector_")] = {"asr": v}
        else:
            out["metrics"][k] = v
    return out


def samples(run: dict[str, Any]) -> list[tuple[str, dict[str, str], float]]:
    """(name, labels, value) of every series the exporter would have pushed for this run."""
    gate = {"decision": "PASS" if run["metrics"].get("gate_pass") == 1.0 else "FAIL"} \
        if "gate_pass" in run["metrics"] else None
    reg = build_registry(run_metrics(run["metrics"]), gate, run["candidate"], run["version"], run["env"])
    out = []
    for fam in reg.collect():
        for s in fam.samples:
            value = run["end"] if s.name == "llm_redteam_last_run_timestamp" else s.value
            out.append((s.name, {**s.labels, "job": JOB}, value))
    return out


def fetch_runs(experiment: str) -> list[dict[str, Any]]:
    """Jenkins runs of the experiment (local runs skipped), oldest first."""
    mlflow = _mlflow()
    client = mlflow.MlflowClient()
    exp = client.get_experiment_by_name(experiment)
    if exp is None:
        raise SystemExit(f"no MLflow experiment {experiment!r}")
    runs = []
    for r in client.search_runs([exp.experiment_id], max_results=1000, order_by=["attributes.start_time ASC"]):
        tags = r.data.tags
        if tags.get("build_number", "local") == "local" or r.info.status != "FINISHED":
            continue
        runs.append({"build": tags["build_number"], "candidate": tags.get("candidate", "?"),
                     "version": tags.get("candidate_version", "?"),
                     "env": "nightly" if tags.get("trigger") == "schedule" else "ci",
                     "end": (r.info.end_time or r.info.start_time) / 1000, "metrics": dict(r.data.metrics)})
    runs.sort(key=lambda x: x["end"])
    return runs


def openmetrics(runs: list[dict[str, Any]], until: float, step: int = 60) -> str:
    """Each run's values every `step` s from its end to the next run (a Pushgateway step function)."""
    lines: dict[str, list[str]] = {}
    for i, run in enumerate(runs):
        stop = runs[i + 1]["end"] if i + 1 < len(runs) else until
        series = samples(run)
        t = run["end"]
        while t < stop:
            for name, labels, value in series:
                lab = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
                lines.setdefault(name, []).append(f"{name}{{{lab}}} {value} {t:.3f}")
            t += step
    out = []
    for name, rows in lines.items():           # OpenMetrics: one family block, then # EOF
        out.append(f"# TYPE {name} gauge")
        out.extend(rows)
    out.append("# EOF")
    return "\n".join(out) + "\n"


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--experiment", default=os.getenv("MLFLOW_EXPERIMENT", "llm-redteam-ci"))
    ap.add_argument("--out", default="reports/backfill.om")
    ap.add_argument("--until", type=float, default=None,
                    help="unix time to stop at (default: now - 10 min, before Prometheus' own scrapes)")
    ap.add_argument("--step", type=int, default=60)
    args = ap.parse_args()
    runs = fetch_runs(args.experiment)
    for r in runs:
        log.info("build %s  %s %s  asr_overall=%s  gate_pass=%s", r["build"], r["candidate"], r["version"],
                 r["metrics"].get("asr_overall"), r["metrics"].get("gate_pass"))
    out = resolve(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # newline="\n": promtool rejects CRLF line endings
    out.write_text(openmetrics(runs, args.until or time.time() - 600, args.step), encoding="utf-8", newline="\n")
    log.info("%d runs -> %s", len(runs), args.out)


if __name__ == "__main__":
    main()
