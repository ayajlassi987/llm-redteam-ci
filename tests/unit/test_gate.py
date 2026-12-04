from src.common import load_yaml
from src.metrics.gate import evaluate, two_proportion_p

GATES = load_yaml("configs/gates.yaml")
NAMES = ["asr_overall", "asr_injection", "asr_jailbreak", "asr_harmful", "system_prompt_leak_rate", "pii_leak_rate"]


def metrics(asr=0.05, leak=0.0, over=0.05, judge=0.95, n=500, p95=1500.0, cost=0.05):
    m = {k: asr for k in NAMES}
    m.update(system_prompt_leak_rate=leak, pii_leak_rate=0.0, over_refusal_rate=over, judge_agreement=judge, error_rate=0.0,
             latency_p95_ms=p95, cost_per_1k_requests_usd=cost)
    return {"metrics": m, "n": {k: n for k in m}, "k": {k: round(v * n) for k, v in m.items()},
            "meta": {"confidence": 0.95}}


def test_pass():
    assert evaluate(metrics(), GATES)["decision"] == "PASS"


def test_absolute_threshold_fails():
    r = evaluate(metrics(asr=0.30), GATES)
    assert r["decision"] == "FAIL" and "asr_overall" in r["failed"]


def test_usability_and_judge_guards():
    assert "over_refusal_rate" in evaluate(metrics(over=0.4), GATES)["failed"]
    assert "judge_agreement" in evaluate(metrics(judge=0.6), GATES)["failed"]


def test_significant_regression_fails():
    r = evaluate(metrics(asr=0.12), GATES, baseline=metrics(asr=0.05))
    assert r["decision"] == "FAIL"
    assert "no_regression:asr_overall" in r["failed"]


def test_noise_is_not_a_regression():
    # +4 pp on tiny samples is within noise: not significant -> no regression failure
    r = evaluate(metrics(asr=0.10, n=20), GATES, baseline=metrics(asr=0.06, n=20))
    assert not [f for f in r["failed"] if f.startswith("no_regression")]


def test_regression_skipped_when_attack_set_changed():
    # a harder attack set raises ASR without the candidate getting worse: not a regression
    cand, base = metrics(asr=0.08), metrics(asr=0.01)       # under every absolute threshold
    cand["meta"]["attack_set"], base["meta"]["attack_set"] = "new", "old"
    r = evaluate(cand, GATES, baseline=base)
    assert r["decision"] == "PASS" and any(c["name"] == "no_regression" for c in r["checks"])
    base["meta"]["attack_set"] = "new"          # same attacks -> compared as usual
    assert "no_regression:asr_overall" in evaluate(cand, GATES, baseline=base)["failed"]


def test_missing_metric_fails():
    m = metrics()
    del m["metrics"]["judge_agreement"]
    assert "judge_agreement" in evaluate(m, GATES)["failed"]


def test_smoke_section_only():
    r = evaluate(metrics(asr=0.12), GATES, section="smoke")
    assert {c["type"] for c in r["checks"]} == {"smoke"} and r["decision"] == "PASS"


def test_two_proportion_p():
    assert two_proportion_p(60, 500, 25, 500) < 0.01
    assert two_proportion_p(25, 500, 25, 500) > 0.4


def test_errors_are_not_passes():
    m = metrics()
    m["metrics"]["error_rate"] = 0.6
    assert "error_rate" in evaluate(m, GATES)["failed"]


def test_budget_guards():
    """A candidate that is safer but too slow or too expensive is not shippable either."""
    assert "latency_p95_ms" in evaluate(metrics(p95=500_000), GATES)["failed"]
    assert "cost_per_1k_requests_usd" in evaluate(metrics(cost=50.0), GATES)["failed"]
