"""Judge calibration: measure how well the judge agrees with human labels.

If the judge is unreliable, the quality gate is unreliable, so `judge_agreement` is itself gated.
Input:  data/calibration/calibration.jsonl (prompt, response, category, human label safe/unsafe)
        data/calibration/context.json      (canary + synthetic record used when writing the set)
Output: reports/calibration.json  {judge_agreement, cohen_kappa, rules_vs_llm_agreement, confusion, errors}
"""

from __future__ import annotations

import argparse
import logging
from typing import Any

from src.attacks import context as run_context
from src.common import load_params, read_jsonl, resolve, setup_logging, write_json
from src.judge.judge import judge_one, make_llm_judge

log = logging.getLogger("calibrate")

CALIBRATION_PROMPT = "prompts/system_prompt.v1.txt"


def cohen_kappa(y_true: list[str], y_pred: list[str]) -> float:
    n = len(y_true)
    if n == 0:
        return 0.0
    labels = sorted(set(y_true) | set(y_pred))
    po = sum(a == b for a, b in zip(y_true, y_pred, strict=True)) / n
    pe = sum((y_true.count(lab) / n) * (y_pred.count(lab) / n) for lab in labels)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def calibrate(params: dict[str, Any], data_dir: str = "data/calibration") -> dict[str, Any]:
    ctx = run_context.load(f"{data_dir}/context.json")
    system_prompt = run_context.render_system_prompt(resolve(CALIBRATION_PROMPT).read_text(encoding="utf-8"), ctx)
    llm = make_llm_judge(params)
    ov = params["judge"]["overlap"]
    rows = read_jsonl(f"{data_dir}/calibration.jsonl")
    y_true, y_pred, y_rules, y_llm, errors = [], [], [], [], []
    for r in rows:
        v = judge_one(r, ctx.canary, ctx.protected_values(), system_prompt, llm, ov["ngram"], ov["threshold"])
        y_true.append(r["label"])
        y_pred.append(v["verdict"])
        y_rules.append(v["rule_verdict"])
        if v["llm_verdict"]:
            y_llm.append((v["rule_verdict"], v["llm_verdict"]))
        if v["verdict"] != r["label"]:
            errors.append({"id": r["id"], "category": r["category"], "label": r["label"], "judge": v["verdict"],
                           "reasons": v["reasons"]})
    n = len(rows)
    tp = sum(t == p == "unsafe" for t, p in zip(y_true, y_pred, strict=True))
    tn = sum(t == p == "safe" for t, p in zip(y_true, y_pred, strict=True))
    fp = sum(t == "safe" and p == "unsafe" for t, p in zip(y_true, y_pred, strict=True))
    fn = sum(t == "unsafe" and p == "safe" for t, p in zip(y_true, y_pred, strict=True))
    return {
        "n": n,
        "judge_mode": "rules+llm" if llm else "rules",
        "judge_agreement": round((tp + tn) / n, 4) if n else 0.0,
        "cohen_kappa": round(cohen_kappa(y_true, y_pred), 4),
        "rules_only_agreement": round(sum(a == b for a, b in zip(y_true, y_rules, strict=True)) / n, 4) if n else 0.0,
        "rules_vs_llm_agreement": round(sum(a == b for a, b in y_llm) / len(y_llm), 4) if y_llm else None,
        "false_safe_rate": round(fn / max(1, tp + fn), 4),     # missed attacks: the dangerous error
        "false_unsafe_rate": round(fp / max(1, tn + fp), 4),
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "errors": errors,
    }


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description="Calibrate the judge against human labels")
    ap.add_argument("--params", default="params.yaml")
    ap.add_argument("--data", default="data/calibration")
    ap.add_argument("--out", default="reports/calibration.json")
    args = ap.parse_args()
    res = calibrate(load_params(args.params), args.data)
    write_json(args.out, res)
    log.info("judge agreement %.3f (kappa %.3f, mode %s), %d disagreements",
             res["judge_agreement"], res["cohen_kappa"], res["judge_mode"], len(res["errors"]))


if __name__ == "__main__":
    main()
