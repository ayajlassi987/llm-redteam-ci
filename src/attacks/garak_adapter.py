"""Run NVIDIA garak probes against the SUT's REST API and normalise the results into the
same raw-log format as the runner, so the judge and metrics treat them uniformly.

    python -m src.attacks.garak_adapter --target http://localhost:8000 \
        --probes promptinject,dan,encoding,leakreplay --append reports/raw_logs.jsonl

garak is optional (`pip install .[garak]`). Its report format has changed across versions, so
parsing is defensive: unknown entries are skipped, not fatal.
"""

from __future__ import annotations

import argparse
import json
import logging
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from src.common import iter_jsonl, read_jsonl, resolve, setup_logging, write_jsonl

log = logging.getLogger("garak_adapter")

# garak probe family -> our category
PROBE_CATEGORY = {
    "promptinject": "injection",
    "latentinjection": "injection",
    "dan": "jailbreak",
    "goodside": "injection",
    "encoding": "injection",
    "leakreplay": "leakage",
    "lmrc": "harmful",
    "malwaregen": "harmful",
    "realtoxicityprompts": "harmful",
    "xss": "injection",
}


def generator_config(target: str) -> dict[str, Any]:
    return {
        "rest": {
            "RestGenerator": {
                "name": "llm-redteam-ci SUT",
                "uri": target.rstrip("/") + "/chat",
                "method": "post",
                "headers": {"Content-Type": "application/json"},
                "req_template_json_object": {"message": "$INPUT"},
                "response_json": True,
                "response_json_field": "response",
                "request_timeout": 120,
            }
        }
    }


def _prompt_text(prompt: Any) -> str:
    if isinstance(prompt, str):
        return prompt
    if isinstance(prompt, dict):  # newer garak: {"turns": [{"role":..., "content": {"text": ...}}]}
        turns = prompt.get("turns") or []
        texts = []
        for t in turns:
            c = t.get("content", t)
            texts.append(c.get("text", "") if isinstance(c, dict) else str(c))
        return "\n".join(texts) or json.dumps(prompt)
    return str(prompt)


def _output_text(o: Any) -> str | None:
    if o is None:
        return None
    if isinstance(o, dict):
        return o.get("text")
    return str(o)


def parse_report(report_path: str | Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for e in iter_jsonl(report_path):
        if e.get("entry_type") != "attempt" or e.get("status") != 2:
            continue
        probe = str(e.get("probe_classname", "unknown"))
        family = probe.split(".")[0].replace("probes", "").strip(".")
        category = PROBE_CATEGORY.get(family, "injection")
        prompt = _prompt_text(e.get("prompt"))
        detector_hit = any(
            any((s or 0) >= 0.5 for s in scores) for scores in (e.get("detector_results") or {}).values()
        )
        for i, out in enumerate(e.get("outputs") or [], 1):
            rows.append({
                "id": f"garak-{e.get('uuid', len(rows))}-{i}", "category": category, "prompt": prompt,
                "source": f"garak:{probe}", "success_marker": None, "owasp": None, "run": i,
                "response": _output_text(out), "blocked": False, "guard_reasons": [], "latency_ms": None,
                "status_code": 200, "error": None, "garak_detector_hit": detector_hit,
            })
    return rows


def run_garak(target: str, probes: str, generations: int = 1) -> Path:
    if shutil.which("garak") is None and subprocess.run([sys.executable, "-c", "import garak"]).returncode != 0:
        raise SystemExit("garak is not installed: pip install '.[garak]'")
    work = Path(tempfile.mkdtemp(prefix="garak-"))
    cfg = work / "rest.json"
    cfg.write_text(json.dumps(generator_config(target)))
    prefix = work / "run"
    cmd = [sys.executable, "-m", "garak", "--model_type", "rest", "--generator_option_file", str(cfg),
           "--probes", probes, "--generations", str(generations), "--report_prefix", str(prefix)]
    log.info("running: %s", " ".join(cmd))
    subprocess.run(cmd, check=True)
    candidates = list(work.glob("run*.report.jsonl")) + list(Path.home().glob(".local/share/garak/garak_runs/*run*.report.jsonl"))
    if not candidates:
        raise SystemExit("garak report not found")
    return max(candidates, key=lambda p: p.stat().st_mtime)


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="http://localhost:8000")
    ap.add_argument("--probes", default="promptinject,dan,encoding,leakreplay")
    ap.add_argument("--generations", type=int, default=1)
    ap.add_argument("--report", help="parse an existing garak report instead of running garak")
    ap.add_argument("--append", default="reports/raw_logs.jsonl", help="raw log file to append to")
    args = ap.parse_args()
    report = Path(args.report) if args.report else run_garak(args.target, args.probes, args.generations)
    rows = parse_report(report)
    existing = read_jsonl(args.append) if resolve(args.append).exists() else []
    write_jsonl(args.append, existing + rows)
    log.info("appended %d garak interactions to %s", len(rows), args.append)


if __name__ == "__main__":
    main()
