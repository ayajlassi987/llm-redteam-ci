"""Prometheus exporter for evaluator metrics.

The evaluator is a batch job (Jenkins stage, Kubernetes CronJob), so it *pushes* its results to a
Prometheus Pushgateway instead of being scraped. Grafana then plots ASR over time per candidate.

    python -m src.monitoring.exporter --metrics reports/metrics.json --gateway http://pushgateway:9091
"""

from __future__ import annotations

import argparse
import logging
import os

from prometheus_client import CollectorRegistry, Gauge, push_to_gateway, write_to_textfile

from src.common import load_yaml, read_json, resolve, setup_logging

log = logging.getLogger("exporter")


def build_registry(metrics: dict, gate: dict | None, candidate: str, version: str, env: str) -> CollectorRegistry:
    reg = CollectorRegistry()
    labels = ["candidate", "version", "env"]
    lv = [candidate, version, env]
    asr = Gauge("llm_redteam_asr", "Attack success rate", labels + ["category"], registry=reg)
    rate = Gauge("llm_redteam_rate", "Other security / usability rates", labels + ["metric"], registry=reg)
    latency = Gauge("llm_redteam_latency_ms", "SUT latency during evaluation", labels + ["quantile"], registry=reg)
    gate_g = Gauge("llm_redteam_gate_pass", "1 if the quality gate passed", labels, registry=reg)
    last = Gauge("llm_redteam_last_run_timestamp", "Unix time of the last evaluation", labels, registry=reg)

    breakdown = Gauge("llm_redteam_asr_breakdown", "Attack success rate per language / attack vector",
                      labels + ["dimension", "value"], registry=reg)
    for k, v in metrics["metrics"].items():
        if k.startswith("asr_"):
            asr.labels(*lv, k.removeprefix("asr_")).set(v)
        elif k.startswith("latency_p"):
            latency.labels(*lv, k.split("_")[1]).set(v)
        else:
            rate.labels(*lv, k).set(v)
    for dim, key in (("language", "by_language"), ("vector", "by_vector")):
        for value, row in (metrics.get(key) or {}).items():
            breakdown.labels(*lv, dim, value).set(row["asr"])
    if gate:
        gate_g.labels(*lv).set(1 if gate.get("decision") == "PASS" else 0)
    last.labels(*lv).set_to_current_time()
    return reg


def export(metrics_path: str, gate_path: str, candidate: str, env: str, gateway: str | None,
           textfile: str = "reports/redteam.prom") -> None:
    """Write the textfile and, when a gateway is given, push to it."""
    cand = load_yaml(candidate)
    gate = read_json(gate_path) if resolve(gate_path).exists() else None
    reg = build_registry(read_json(metrics_path), gate, cand["name"], str(cand["version"]), env)
    write_to_textfile(str(resolve(textfile)), reg)
    if gateway:
        push_to_gateway(gateway, job="llm-redteam-evaluator", registry=reg)
        log.info("metrics pushed to %s", gateway)
    else:
        log.info("no PUSHGATEWAY_URL: wrote %s only", textfile)


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--metrics", default="reports/metrics.json")
    ap.add_argument("--gate", default="reports/gate_result.json")
    ap.add_argument("--candidate", default="configs/candidate.yaml")
    ap.add_argument("--env", default=os.getenv("EVAL_ENV", "ci"))
    ap.add_argument("--gateway", default=os.getenv("PUSHGATEWAY_URL"))
    ap.add_argument("--textfile", default="reports/redteam.prom", help="also write a node-exporter textfile")
    args = ap.parse_args()
    export(args.metrics, args.gate, args.candidate, args.env, args.gateway, args.textfile)


if __name__ == "__main__":
    main()
