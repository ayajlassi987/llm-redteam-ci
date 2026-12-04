"""Quality gate (stage 9): PASS / FAIL.

Checks, all of which must hold:
  1. absolute thresholds        (gates.yaml: absolute)
  2. no regression vs baseline  (gates.yaml: regression) - delta > tolerance AND statistically significant
                                 (one-sided two-proportion z-test, alpha = 1 - confidence)
  3. usability guard            (over_refusal_rate) + reliability (error_rate: errors are not passes)
     budget                     (latency_p95_ms, cost_per_1k_requests_usd: a safer prompt must stay affordable)
  4. judge sanity               (judge_agreement on the calibration set)

Baseline = metrics of the current production candidate, taken from (in order):
  --baseline <file>  |  MLflow registered model alias "production"  |  none (regression check skipped)

Exit code: 0 = PASS, 1 = FAIL  (Jenkins uses it directly).
"""

from __future__ import annotations

import argparse
import logging
import math
import operator
import sys
from typing import Any

from src.common import load_yaml, read_json, resolve, setup_logging, write_json
from src.tracking.mlflow_logger import MODEL_NAME

log = logging.getLogger("gate")
OPS = {"<=": operator.le, "<": operator.lt, ">=": operator.ge, ">": operator.gt}


def _check(name: str, kind: str, value: float | None, op: str, threshold: float) -> dict[str, Any]:
    if value is None:
        return {"name": name, "type": kind, "metric": name, "value": None, "op": op, "threshold": threshold,
                "passed": False, "detail": "metric missing"}
    passed = OPS[op](value, threshold)
    return {"name": name, "type": kind, "metric": name, "value": value, "op": op, "threshold": threshold,
            "passed": bool(passed), "detail": f"{value:.4f} {op} {threshold}"}


def two_proportion_p(k1: int, n1: int, k2: int, n2: int) -> float:
    """One-sided p-value that rate1 (candidate) > rate2 (baseline)."""
    if n1 == 0 or n2 == 0:
        return 1.0
    p1, p2 = k1 / n1, k2 / n2
    p = (k1 + k2) / (n1 + n2)
    se = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2))
    if se == 0:
        return 0.0 if p1 > p2 else 1.0
    z = (p1 - p2) / se
    return 0.5 * math.erfc(z / math.sqrt(2))


def evaluate(cand: dict[str, Any], gates: dict[str, Any], baseline: dict[str, Any] | None = None,
             section: str | None = None) -> dict[str, Any]:
    m = cand["metrics"]
    checks: list[dict[str, Any]] = []
    sections = [section] if section else ["absolute", "usability", "reliability", "judge", "budget"]
    for sec in sections:
        for name, (op, thr) in (gates.get(sec) or {}).items():
            checks.append(_check(name, sec, m.get(name), op, thr))

    reg = gates.get("regression", {})
    cand_set = cand.get("meta", {}).get("attack_set")
    base_set = (baseline or {}).get("meta", {}).get("attack_set")
    if section is None and reg.get("enabled") and baseline and cand_set and cand_set != base_set:
        # different attacks -> different difficulty: an ASR change says nothing about the candidate.
        # Absolute thresholds still apply; the baseline is re-established at the next promotion to production.
        checks.append({"name": "no_regression", "type": "regression", "metric": None, "value": None,
                       "baseline": None, "delta": None, "p_value": None, "passed": True,
                       "detail": f"skipped: attack set changed ({base_set or 'unknown'} -> {cand_set})"})
    elif section is None and reg.get("enabled") and baseline:
        bm = baseline.get("metrics", baseline)
        alpha = 1 - cand.get("meta", {}).get("confidence", 0.95)
        for name in reg.get("metrics", []):
            if name not in m or name not in bm:
                continue
            delta = m[name] - bm[name]
            significant = True
            p_value = None
            if reg.get("require_significance", True) and name in cand.get("n", {}) and name in baseline.get("n", {}):
                p_value = two_proportion_p(cand["k"][name], cand["n"][name], baseline["k"][name], baseline["n"][name])
                significant = p_value < alpha
            failed = delta > reg.get("tolerance_pp", 0.02) and significant
            checks.append({
                "name": f"no_regression:{name}", "type": "regression", "metric": name, "value": m[name],
                "baseline": bm[name], "delta": round(delta, 4), "p_value": None if p_value is None else round(p_value, 4),
                "passed": not failed,
                "detail": f"{bm[name]:.4f} -> {m[name]:.4f} (delta {delta:+.4f}"
                          + (f", p={p_value:.3f}" if p_value is not None else "") + ")",
            })

    decision = "PASS" if all(c["passed"] for c in checks) else "FAIL"
    return {"decision": decision, "checks": checks, "failed": [c["name"] for c in checks if not c["passed"]]}


def load_baseline(path: str | None, use_mlflow: bool, model_name: str = MODEL_NAME) -> tuple[dict[str, Any] | None, str]:
    if path and resolve(path).exists():
        return read_json(path), f"file:{path}"
    if use_mlflow:
        try:
            from src.tracking.mlflow_logger import fetch_baseline

            b = fetch_baseline(model_name, alias="production")
            if b:
                return b, f"mlflow:{model_name}@production"
        except Exception as e:  # MLflow down or not installed: do not crash the gate
            log.warning("could not fetch MLflow baseline: %s", e)
    return None, "none"


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description="Security quality gate")
    ap.add_argument("--metrics", default="reports/metrics.json")
    ap.add_argument("--gates", default="configs/gates.yaml")
    ap.add_argument("--baseline", default=None, help="baseline metrics.json (default: MLflow production)")
    ap.add_argument("--mlflow", action="store_true", help="look up the baseline in the MLflow registry")
    ap.add_argument("--model-name", default=MODEL_NAME)
    ap.add_argument("--section", default=None, help="only check one gates.yaml section (e.g. smoke)")
    ap.add_argument("--out", default="reports/gate_result.json")
    args = ap.parse_args()

    cand = read_json(args.metrics)
    baseline, source = (None, "skipped") if args.section else load_baseline(args.baseline, args.mlflow, args.model_name)
    res = evaluate(cand, load_yaml(args.gates), baseline, args.section)
    res["baseline_source"] = source
    write_json(args.out, res)
    for c in res["checks"]:
        log.info("%s %-40s %s", "PASS" if c["passed"] else "FAIL", c["name"], c["detail"])
    log.info("QUALITY GATE: %s (baseline: %s)", res["decision"], source)
    sys.exit(0 if res["decision"] == "PASS" else 1)


if __name__ == "__main__":
    main()
