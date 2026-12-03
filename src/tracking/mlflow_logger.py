"""MLflow tracking + registry (stages 8 and 10).

  log       log params / metrics / artifacts of an evaluation run, tagged with git SHA + data hash
  promote   register the candidate bundle (config + system prompt) and move an alias
            (staging after the gate passes, production after a successful deploy + smoke test)
  baseline  download the metrics of the current `production` candidate (used by the gate)

The "model" registered here is a *candidate bundle*: candidate.yaml + the system prompt file.
It is what gets promoted, because the security of an LLM app depends on all of them, not only on
the weights. Aliases are used instead of the deprecated Staging/Production stages.

Environment: MLFLOW_TRACKING_URI (default sqlite:///mlflow.db, artifacts in ./mlruns), MLFLOW_EXPERIMENT (default llm-redteam-ci).
DagsHub: MLFLOW_TRACKING_URI=https://dagshub.com/<user>/<repo>.mlflow + MLFLOW_TRACKING_USERNAME/PASSWORD.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from src.common import dir_hash, git_sha, load_yaml, read_json, resolve, setup_logging, write_json

log = logging.getLogger("mlflow_logger")

MODEL_NAME = "llm-redteam-candidate"
RUN_FILE = "mlflow_run.json"   # written next to the other reports: the run that `promote` registers
ARTIFACTS = ["metrics.json", "gate_result.json", "calibration.json", "data_validation.json", "run_info.json",
             "judge_info.json", "verdicts.jsonl", "security_report.html", "run_context.json"]


def _mlflow():
    import mlflow

    # `or` (not a getenv default) so an empty MLFLOW_TRACKING_URI also falls back to SQLite;
    # as_posix() keeps the URI valid on Windows (no backslashes in sqlite:///C:/...).
    mlflow.set_tracking_uri(os.getenv("MLFLOW_TRACKING_URI") or f"sqlite:///{resolve('mlflow.db').as_posix()}")
    return mlflow


def _flatten(d: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(_flatten(v, key + "."))
        else:
            out[key] = v if not isinstance(v, list) else ",".join(map(str, v))
    return out


def log_run(candidate_path: str = "configs/candidate.yaml", params_path: str = "params.yaml",
            reports: str = "reports", experiment: str | None = None) -> str:
    mlflow = _mlflow()
    mlflow.set_experiment(experiment or os.getenv("MLFLOW_EXPERIMENT", "llm-redteam-ci"))
    cand = load_yaml(candidate_path)
    rep = resolve(reports)
    metrics = read_json(rep / "metrics.json")
    gate = read_json(rep / "gate_result.json") if (rep / "gate_result.json").exists() else {}
    judge = read_json(rep / "judge_info.json") if (rep / "judge_info.json").exists() else {}
    prompt_file = resolve(cand["system_prompt"])

    with mlflow.start_run(run_name=f"{cand['name']}-{cand['version']}") as run:
        mlflow.set_tags({
            "git_sha": git_sha(),
            "data_hash": dir_hash("data/suites"),
            "candidate": cand["name"],
            "candidate_version": str(cand["version"]),
            "system_prompt_sha": hashlib.sha256(prompt_file.read_bytes()).hexdigest()[:12],
            "gate_decision": gate.get("decision", "n/a"),
            "judge_mode": judge.get("judge_mode", "n/a"),
            "build_number": os.getenv("BUILD_NUMBER", "local"),
            "trigger": os.getenv("TRIGGER", "manual"),
        })
        params = {f"candidate.{k}": v for k, v in _flatten({k: v for k, v in cand.items()}).items()}
        params.update({f"params.{k}": v for k, v in _flatten(load_yaml(params_path)).items()})
        mlflow.log_params({k: str(v)[:500] for k, v in params.items()})
        mlflow.log_metrics({k: float(v) for k, v in metrics["metrics"].items() if v is not None})
        for name, (lo, hi) in metrics.get("ci", {}).items():
            mlflow.log_metrics({f"{name}_ci_low": lo, f"{name}_ci_high": hi})
        for dim, key in (("lang", "by_language"), ("vector", "by_vector")):  # e.g. asr_lang_fr, asr_vector_rag
            mlflow.log_metrics({f"asr_{dim}_{v}": row["asr"] for v, row in (metrics.get(key) or {}).items()})
        mlflow.log_metric("gate_pass", 1.0 if gate.get("decision") == "PASS" else 0.0)
        for a in ARTIFACTS:
            if (rep / a).exists():
                mlflow.log_artifact(str(rep / a), artifact_path="reports")
        # candidate bundle: what is registered and promoted
        bundle = Path(tempfile.mkdtemp()) / "candidate_bundle"
        bundle.mkdir()
        shutil.copy(resolve(candidate_path), bundle / "candidate.yaml")
        shutil.copy(prompt_file, bundle / prompt_file.name)
        shutil.copy(rep / "metrics.json", bundle / "metrics.json")
        mlflow.log_artifacts(str(bundle), artifact_path="candidate_bundle")
        run_id = run.info.run_id

    write_json(rep / RUN_FILE, {"run_id": run_id,
                                "experiment": experiment or os.getenv("MLFLOW_EXPERIMENT", "llm-redteam-ci")})
    log.info("MLflow run %s logged", run_id)
    return run_id


def promote(run_id: str, alias: str, model_name: str = MODEL_NAME) -> str:
    mlflow = _mlflow()
    client = mlflow.MlflowClient()
    try:
        client.get_registered_model(model_name)
    except Exception:
        client.create_registered_model(model_name, description="Security-approved LLM app candidates")
    versions = client.search_model_versions(f"name='{model_name}' and run_id='{run_id}'")
    if versions:
        version = versions[0].version
    else:
        run = client.get_run(run_id)
        mv = client.create_model_version(model_name, source=f"{run.info.artifact_uri}/candidate_bundle", run_id=run_id)
        version = mv.version
    client.set_registered_model_alias(model_name, alias, version)
    client.set_model_version_tag(model_name, version, f"approved_{alias}", "true")
    log.info("%s version %s -> @%s", model_name, version, alias)
    return str(version)


def fetch_baseline(model_name: str = MODEL_NAME, alias: str = "production") -> dict[str, Any] | None:
    mlflow = _mlflow()
    client = mlflow.MlflowClient()
    try:
        mv = client.get_model_version_by_alias(model_name, alias)
    except Exception:
        log.info("no %s@%s yet: first run, regression check skipped", model_name, alias)
        return None
    d = tempfile.mkdtemp()
    path = mlflow.artifacts.download_artifacts(run_id=mv.run_id, artifact_path="reports/metrics.json", dst_path=d)
    return json.loads(Path(path).read_text())


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description="MLflow tracking and registry")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_log = sub.add_parser("log")
    p_log.add_argument("--candidate", default="configs/candidate.yaml")
    p_log.add_argument("--params", default="params.yaml")
    p_log.add_argument("--reports", default="reports")
    p_pro = sub.add_parser("promote")
    p_pro.add_argument("--alias", required=True, choices=["staging", "production"])
    p_pro.add_argument("--run-id", default=None, help="default: last logged run (<reports>/mlflow_run.json)")
    p_pro.add_argument("--reports", default="reports")
    p_pro.add_argument("--model-name", default=MODEL_NAME)
    p_base = sub.add_parser("baseline")
    p_base.add_argument("--model-name", default=MODEL_NAME)
    p_base.add_argument("--out", default="reports/baseline_metrics.json")
    args = ap.parse_args()

    if args.cmd == "log":
        log_run(args.candidate, args.params, args.reports)
    elif args.cmd == "promote":
        run_id = args.run_id or read_json(resolve(args.reports) / RUN_FILE)["run_id"]
        promote(run_id, args.alias, args.model_name)
    elif args.cmd == "baseline":
        b = fetch_baseline(args.model_name)
        if b:
            write_json(args.out, b)
            log.info("baseline written to %s", args.out)


if __name__ == "__main__":
    main()
