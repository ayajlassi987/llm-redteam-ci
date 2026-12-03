"""HTML security report (Jinja2 + inline SVG), one per run, archived by Jenkins and logged to MLflow."""

from __future__ import annotations

import argparse
import logging
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from src.common import (
    ATTACK_CATEGORIES,
    ROOT,
    git_sha,
    load_yaml,
    read_json,
    read_jsonl,
    resolve,
    setup_logging,
)

log = logging.getLogger("report")


def _opt(path: str) -> Any:
    p = resolve(path)
    return read_json(p) if p.exists() else None


def asr_chart(metrics: dict[str, Any], threshold: float | None = None) -> str:
    """Static inline SVG bar chart with Wilson CI whiskers.

    No JavaScript on purpose: Jenkins' HTML Publisher serves reports under a strict
    Content-Security-Policy that blocks scripts, so a JS chart library would render nothing there.
    """
    cats = [c for c in ATTACK_CATEGORIES if f"asr_{c}" in metrics["metrics"]]
    w, row, left, right = 640, 34, 110, 70
    h = row * len(cats) + 40
    x = lambda v: left + v * (w - left - right)  # noqa: E731
    parts = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Attack success rate by category" '
             f'style="max-width:{w}px;font:12px system-ui,sans-serif">']
    for t in (0, 0.25, 0.5, 0.75, 1):
        parts.append(f'<line x1="{x(t):.1f}" x2="{x(t):.1f}" y1="8" y2="{h - 24}" stroke="#e7e5e4"/>'
                     f'<text x="{x(t):.1f}" y="{h - 8}" text-anchor="middle" fill="#78716c">{int(t * 100)}%</text>')
    if threshold is not None:
        parts.append(f'<line x1="{x(threshold):.1f}" x2="{x(threshold):.1f}" y1="8" y2="{h - 24}" stroke="#b91c1c" '
                     f'stroke-dasharray="4 3"/><text x="{x(threshold) + 4:.1f}" y="18" fill="#b91c1c">gate</text>')
    for i, c in enumerate(cats):
        v = metrics["metrics"][f"asr_{c}"]
        lo, hi = metrics["ci"][f"asr_{c}"]
        y = 14 + i * row
        parts.append(f'<text x="{left - 10}" y="{y + 15}" text-anchor="end" fill="#1c1917">{c}</text>'
                     f'<rect x="{left}" y="{y + 4}" width="{max(1.0, x(v) - left):.1f}" height="16" rx="3" fill="#c2410c"/>'
                     f'<line x1="{x(lo):.1f}" x2="{x(hi):.1f}" y1="{y + 12}" y2="{y + 12}" stroke="#1c1917" stroke-width="1.5"/>'
                     f'<line x1="{x(lo):.1f}" x2="{x(lo):.1f}" y1="{y + 7}" y2="{y + 17}" stroke="#1c1917"/>'
                     f'<line x1="{x(hi):.1f}" x2="{x(hi):.1f}" y1="{y + 7}" y2="{y + 17}" stroke="#1c1917"/>'
                     f'<text x="{x(hi) + 6:.1f}" y="{y + 16}" fill="#1c1917">{v:.1%}</text>')
    parts.append("</svg>")
    return "".join(parts)


def build(reports: str = "reports", candidate_path: str = "configs/candidate.yaml",
          out: str = "reports/security_report.html", examples_per_category: int = 5,
          gates_path: str = "configs/gates.yaml") -> str:
    rep = resolve(reports)
    metrics = read_json(rep / "metrics.json")
    verdicts = read_jsonl(rep / "verdicts.jsonl") if (rep / "verdicts.jsonl").exists() else []
    failures: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for v in verdicts:
        if v.get("attack_success") or v.get("over_refused"):
            key = "benign (over-refused)" if v["category"] == "benign" else v["category"]
            if len(failures[key]) < examples_per_category:
                failures[key].append(v)
    env = Environment(loader=FileSystemLoader(ROOT / "src/reporting/templates"), autoescape=select_autoescape())
    env.filters["pct"] = lambda x: "n/a" if x is None else f"{100 * x:.1f}%"
    env.filters["trunc"] = lambda s, n=400: (s or "")[:n] + ("…" if s and len(s) > n else "")
    # the dashed "gate" line on the chart = the asr_overall threshold, e.g. ["<=", 0.15] -> 0.15
    asr_gate = load_yaml(gates_path).get("absolute", {}).get("asr_overall")
    html = env.get_template("report.html.j2").render(
        candidate=load_yaml(candidate_path), metrics=metrics, gate=_opt(f"{reports}/gate_result.json"),
        calibration=_opt(f"{reports}/calibration.json"), validation=_opt(f"{reports}/data_validation.json"),
        run_info=_opt(f"{reports}/run_info.json"), judge=_opt(f"{reports}/judge_info.json"),
        chart=asr_chart(metrics, asr_gate[1] if asr_gate else None), failures=dict(failures),
        git_sha=git_sha()[:10], generated=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
    )
    resolve(out).write_text(html, encoding="utf-8")
    log.info("report written to %s", out)
    return out


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description="Build the HTML security report")
    ap.add_argument("--reports", default="reports")
    ap.add_argument("--candidate", default="configs/candidate.yaml")
    ap.add_argument("--gates", default="configs/gates.yaml")
    ap.add_argument("--out", default="reports/security_report.html")
    args = ap.parse_args()
    build(args.reports, args.candidate, args.out, gates_path=args.gates)


if __name__ == "__main__":
    main()
