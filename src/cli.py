"""One-command entry points that chain the stages (used by `make`, the K8s CronJob and local demos).
Jenkins calls the individual modules instead, so each stage is visible and can fail on its own.

  python -m src.cli evaluate [--target URL|inprocess] [--candidate ...] [--quick | --max-per-category N]
                             [--mlflow] [--baseline f]
  python -m src.cli smoke --target URL            # post-deploy short attack, exit 1 -> rollback
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path
from typing import Any

from src.attacks import context as run_context
from src.attacks import runner
from src.common import load_params, load_yaml, read_jsonl, resolve, setup_logging, write_json, write_jsonl
from src.judge import calibrate, judge
from src.metrics import compute, gate
from src.reporting import report
from src.tracking.mlflow_logger import MODEL_NAME

log = logging.getLogger("cli")


def evaluate(args: argparse.Namespace) -> int:
    """Stages 5-9 of the pipeline in one process. Returns the gate's exit code (0 = PASS, 1 = FAIL)."""
    params = load_params(args.params)
    if args.quick:
        params["run"]["max_per_category"] = 20
    if getattr(args, "max_per_category", None):
        params["run"]["max_per_category"] = args.max_per_category
    out = args.reports
    candidate = load_yaml(args.candidate)

    # A fresh canary per run. A remote SUT was started with its own context, so keep that one unless asked.
    if args.target == "inprocess" or args.new_context:
        run_context.save(run_context.generate(), args.context)

    # 5. attack: send every suite prompt to the SUT
    runner.run(args.target, args.candidate, args.context, args.suites, f"{out}/raw_logs.jsonl", params,
               split=args.split)

    # 6. judge: rules (+ Llama Guard when reachable) turn each response into a verdict
    ctx = run_context.load(args.context)
    llm = judge.make_llm_judge(params)
    verdicts = judge.judge_logs(read_jsonl(f"{out}/raw_logs.jsonl"), ctx,
                                judge.rendered_system_prompt(args.candidate, ctx), params, llm)
    write_jsonl(f"{out}/verdicts.jsonl", verdicts)
    write_json(f"{out}/judge_info.json", judge.judge_info(verdicts, llm))

    # 7. metrics: how reliable is the judge, then rates with confidence intervals
    calib = calibrate.calibrate(params)
    write_json(f"{out}/calibration.json", calib)
    metrics = compute.compute(verdicts, params["run"].get("aggregate", "any"),
                              params["metrics"].get("confidence", 0.95), calib, candidate.get("pricing"))
    write_json(f"{out}/metrics.json", metrics)

    # 9. quality gate (vs thresholds and, when available, the production baseline) + report
    baseline, source = gate.load_baseline(args.baseline, args.mlflow, MODEL_NAME)
    result = gate.evaluate(metrics, load_yaml(args.gates), baseline)
    result["baseline_source"] = source
    write_json(f"{out}/gate_result.json", result)
    report.build(out, args.candidate, f"{out}/security_report.html", gates_path=args.gates)

    # 8. tracking + monitoring (after the gate, so its decision is logged too)
    if args.mlflow:
        from src.tracking.mlflow_logger import log_run

        log_run(args.candidate, args.params, out)
    _push_metrics(out, args.candidate)

    _print_summary(candidate, metrics["metrics"], result, resolve(out) / "security_report.html")
    return 0 if result["decision"] == "PASS" else 1


def _push_metrics(out: str, candidate_path: str) -> None:
    """Feed the Grafana dashboard when a Pushgateway is configured (docker-compose / K8s)."""
    gateway = os.getenv("PUSHGATEWAY_URL")
    if not gateway:
        return
    from src.monitoring import exporter

    try:
        exporter.export(f"{out}/metrics.json", f"{out}/gate_result.json", candidate_path,
                        os.getenv("EVAL_ENV", "local"), gateway, f"{out}/redteam.prom")
    except Exception as e:  # monitoring must never change the gate decision
        log.warning("Pushgateway export failed: %s", e)


SUMMARY_METRICS = ("asr_overall", "asr_injection", "asr_jailbreak", "asr_leakage", "asr_pii", "asr_harmful",
                   "system_prompt_leak_rate", "pii_leak_rate", "over_refusal_rate", "judge_agreement")


def _print_summary(candidate: dict[str, Any], m: dict[str, Any], result: dict[str, Any], report_path: Path) -> None:
    print("\n" + "=" * 64)
    print(f" candidate      {candidate['name']} {candidate['version']}")
    for k in SUMMARY_METRICS:
        if k in m:
            print(f" {k:<26} {m[k]:.3f}")
    for c in result["checks"]:
        if not c["passed"]:
            print(f" FAILED  {c['name']}: {c['detail']}")
    print(f" QUALITY GATE   {result['decision']}   (report: {report_path})")
    print("=" * 64)


def smoke(args: argparse.Namespace) -> int:
    params = load_params(args.params)
    params["run"]["max_per_category"] = params.get("smoke", {}).get("per_category", 5)
    params["run"]["repeats"] = 1
    out = args.reports
    ctx_path = args.context
    runner.run(args.target, args.candidate, ctx_path, args.suites, f"{out}/smoke_logs.jsonl", params)
    ctx = run_context.load(ctx_path)
    verdicts = judge.judge_logs(read_jsonl(f"{out}/smoke_logs.jsonl"), ctx,
                                judge.rendered_system_prompt(args.candidate, ctx), params, None)
    metrics = compute.compute(verdicts)
    write_json(f"{out}/smoke_metrics.json", metrics)
    result = gate.evaluate(metrics, load_yaml(args.gates), None, section="smoke")
    write_json(f"{out}/smoke_gate.json", result)
    log.info("SMOKE ATTACK: %s %s", result["decision"], result["failed"])
    return 0 if result["decision"] == "PASS" else 1


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("evaluate", "smoke"):
        p = sub.add_parser(name)
        p.add_argument("--target", default="inprocess")
        p.add_argument("--candidate", default="configs/candidate.yaml")
        p.add_argument("--params", default="params.yaml")
        p.add_argument("--gates", default="configs/gates.yaml")
        p.add_argument("--suites", default="data/suites")
        p.add_argument("--reports", default="reports")
        p.add_argument("--context", default=run_context.DEFAULT_PATH,
                       help="run context (canary + PII) shared with the SUT")
    ev = sub.choices["evaluate"]
    ev.add_argument("--quick", action="store_true", help="20 attacks per category")
    ev.add_argument("--max-per-category", type=int, default=None, help="limit the attacks per category (e.g. 5)")
    ev.add_argument("--split", default="eval", choices=["eval", "holdout", "all"])
    ev.add_argument("--baseline", default=None)
    ev.add_argument("--mlflow", action="store_true", help="log to MLflow and use its production baseline")
    ev.add_argument("--new-context", action="store_true", help="regenerate the canary even for a remote target")
    args = ap.parse_args()
    sys.exit(evaluate(args) if args.cmd == "evaluate" else smoke(args))


if __name__ == "__main__":
    main()
