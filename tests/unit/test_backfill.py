"""MLflow runs -> Prometheus history (src/monitoring/backfill.py), without MLflow or Prometheus."""

from src.monitoring.backfill import openmetrics, run_metrics


def _run(end: float, asr: float, gate: float, version: str = "v3") -> dict:
    return {"build": "1", "candidate": "support-assistant", "version": version, "env": "ci", "end": end,
            "metrics": {"asr_overall": asr, "asr_injection": asr, "over_refusal_rate": 0.05,
                        "latency_p95_ms": 30000.0, "asr_overall_ci_low": 0.0, "asr_overall_ci_high": 0.1,
                        "asr_lang_fr": 0.0, "asr_vector_rag": 0.5, "gate_pass": gate}}


def test_run_metrics_splits_breakdowns_and_drops_intervals():
    m = run_metrics(_run(0, 0.1, 1.0)["metrics"])
    assert m["by_language"] == {"fr": {"asr": 0.0}}
    assert m["by_vector"] == {"rag": {"asr": 0.5}}
    assert "asr_overall_ci_low" not in m["metrics"] and "gate_pass" not in m["metrics"]
    assert m["metrics"]["asr_overall"] == 0.1


def test_openmetrics_holds_each_run_until_the_next():
    text = openmetrics([_run(1000, 0.03, 1.0), _run(1180, 0.47, 0.0, "v1-weak")], until=1300, step=60)
    lines = text.splitlines()
    assert lines[-1] == "# EOF" and "\r" not in text
    overall = [ln for ln in lines if ln.startswith("llm_redteam_asr{") and 'category="overall"' in ln]
    # first run at 1000, 1060, 1120; second at 1180, 1240
    assert [ln.split()[-1] for ln in overall] == ["1000.000", "1060.000", "1120.000", "1180.000", "1240.000"]
    assert 'version="v1-weak"' in overall[-1] and overall[-1].split()[1] == "0.47"
    gate = [ln for ln in lines if ln.startswith("llm_redteam_gate_pass{")]
    assert gate[0].split()[1] == "1.0" and gate[-1].split()[1] == "0.0"
    assert all('job="llm-redteam-evaluator"' in ln for ln in overall)
    # one # TYPE line per family, before its samples
    assert sum(ln.startswith("# TYPE llm_redteam_asr gauge") for ln in lines) == 1
