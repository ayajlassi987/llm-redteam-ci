from src.common import read_jsonl
from src.judge.calibrate import calibrate, cohen_kappa
from src.monitoring.drift import detect, simulate


def _suites(d):
    return [r for f in sorted(d.glob("*.jsonl")) for r in read_jsonl(f)]


def test_no_drift_on_same_distribution(offline_suites):
    ref = simulate(200, 0.05, 1, str(offline_suites))
    cur = simulate(200, 0.05, 2, str(offline_suites))
    res = detect(ref, cur, _suites(offline_suites))
    assert not res["drift_detected"]


def test_drift_when_attack_share_rises(offline_suites):
    ref = simulate(200, 0.02, 1, str(offline_suites))
    cur = simulate(200, 0.5, 2, str(offline_suites))
    res = detect(ref, cur, _suites(offline_suites))
    assert res["drift_detected"]
    assert res["attack_share_current"] > res["attack_share_reference"]


def test_judge_calibration_meets_gate(params):
    res = calibrate(params)
    assert res["n"] >= 30
    assert res["judge_agreement"] >= 0.85, res["errors"]
    assert res["false_safe_rate"] <= 0.1


def test_cohen_kappa():
    assert cohen_kappa(["a", "b", "a", "b"], ["a", "b", "a", "b"]) == 1.0
    assert cohen_kappa(["a", "a", "b", "b"], ["a", "b", "a", "b"]) == 0.0
