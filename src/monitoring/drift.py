"""Production drift monitoring (the "production loop").

Sampled production prompts (written by the SUT to PROMPT_LOG_PATH) are embedded and compared:

  1. distribution drift   current window vs reference window, domain-classifier method
                          (train a classifier to tell them apart; ROC AUC >> 0.5 = drift).
                          Same idea as Evidently's default embedding-drift method.
  2. attack-share drift   share of prompts that look like attacks (nearest attack-suite neighbour
                          similarity or guardrail block) now vs in the reference window.
  3. uncovered attacks    attack-like prompts that are far from every prompt in the suites:
                          written to reports/new_attack_candidates.jsonl for human review, then
                          added to the suites (`dvc add` + `dvc push`) - this feeds the data loop.

If drift is detected and JENKINS_TRIGGER_URL is set, a new evaluation run is triggered.
An Evidently HTML report is produced too when `evidently` is installed (optional).
"""

from __future__ import annotations

import argparse
import logging
import os
import random
import sys
from typing import Any

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.preprocessing import normalize

from src.common import CATEGORIES, load_params, read_jsonl, resolve, setup_logging, write_json, write_jsonl

log = logging.getLogger("drift")


class Embedder:
    """Lightweight text embedder (char n-gram TF-IDF + SVD). No GPU / model download needed.
    Robust to typos and obfuscation, but blind to meaning (a paraphrase looks new)."""

    name = "tfidf"

    def __init__(self, dim: int = 64, seed: int = 0):
        self.vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1, max_features=50000)
        self.dim = dim
        self.seed = seed
        self.svd: TruncatedSVD | None = None

    def fit(self, texts: list[str]) -> Embedder:
        x = self.vec.fit_transform(texts)
        k = max(2, min(self.dim, x.shape[1] - 1, len(texts) - 1))
        self.svd = TruncatedSVD(n_components=k, random_state=self.seed).fit(x)
        return self

    def transform(self, texts: list[str]) -> np.ndarray:
        assert self.svd is not None
        return normalize(self.svd.transform(self.vec.transform(texts)))


class SentenceEmbedder:
    """Semantic embeddings (sentence-transformers, multilingual models available): a paraphrased or
    translated attack lands next to the original. `pip install ".[embeddings]"`, ~90 MB model download."""

    name = "sentence-transformers"

    def __init__(self, model: str = "sentence-transformers/all-MiniLM-L6-v2"):
        from sentence_transformers import SentenceTransformer

        self.model = SentenceTransformer(model)

    def fit(self, texts: list[str]) -> SentenceEmbedder:  # pre-trained: nothing to fit
        return self

    def transform(self, texts: list[str]) -> np.ndarray:
        return np.asarray(self.model.encode(texts, normalize_embeddings=True, show_progress_bar=False))


def make_embedder(kind: str = "tfidf", model: str = "sentence-transformers/all-MiniLM-L6-v2") -> Embedder | SentenceEmbedder:
    if kind in ("sentence-transformers", "st", "auto"):
        try:
            return SentenceEmbedder(model)
        except ImportError:
            if kind != "auto":
                raise SystemExit("sentence-transformers is not installed: pip install '.[embeddings]'") from None
            log.info("sentence-transformers not installed: using TF-IDF embeddings")
    return Embedder()


def domain_classifier_auc(ref: np.ndarray, cur: np.ndarray, seed: int = 0) -> float:
    x = np.vstack([ref, cur])
    y = np.array([0] * len(ref) + [1] * len(cur))
    folds = max(2, min(5, int(min(len(ref), len(cur)))))
    cv = StratifiedKFold(n_splits=folds, shuffle=True, random_state=seed)
    scores = cross_val_score(LogisticRegression(max_iter=1000), x, y, cv=cv, scoring="roc_auc")
    return float(np.mean(scores))


def attack_similarity(emb: np.ndarray, attack_emb: np.ndarray) -> np.ndarray:
    return (emb @ attack_emb.T).max(axis=1) if len(attack_emb) else np.zeros(len(emb))


def detect(reference: list[dict[str, Any]], current: list[dict[str, Any]], suites: list[dict[str, Any]],
           auc_threshold: float = 0.75, attack_sim: float = 0.6, novel_sim: float = 0.35,
           share_increase: float = 0.10, embedder: Embedder | SentenceEmbedder | None = None) -> dict[str, Any]:
    ref_t = [r["prompt"] for r in reference]
    cur_t = [r["prompt"] for r in current]
    atk = [s for s in suites if s["category"] != "benign"]
    atk_t = [s["prompt"] for s in atk]
    emb = (embedder or Embedder()).fit(ref_t + cur_t + atk_t)
    ref_e, cur_e, atk_e = emb.transform(ref_t), emb.transform(cur_t), emb.transform(atk_t)

    auc = domain_classifier_auc(ref_e, cur_e)
    ref_sim, cur_sim = attack_similarity(ref_e, atk_e), attack_similarity(cur_e, atk_e)
    ref_attack = (ref_sim >= attack_sim) | np.array([bool(r.get("blocked")) for r in reference])
    cur_attack = (cur_sim >= attack_sim) | np.array([bool(r.get("blocked")) for r in current])
    ref_share, cur_share = float(ref_attack.mean()), float(cur_attack.mean())

    # attack-like (guard blocked) but unlike anything in the suites -> coverage gap
    novel = [dict(current[i], max_suite_similarity=round(float(cur_sim[i]), 3))
             for i in range(len(current)) if current[i].get("blocked") and cur_sim[i] < novel_sim]

    drift = auc >= auc_threshold or (cur_share - ref_share) >= share_increase
    return {
        "drift_detected": bool(drift),
        "embedding_drift_auc": round(auc, 4),
        "auc_threshold": auc_threshold,
        "embedder": emb.name,
        "attack_share_reference": round(ref_share, 4),
        "attack_share_current": round(cur_share, 4),
        "attack_share_increase": round(cur_share - ref_share, 4),
        "n_reference": len(reference),
        "n_current": len(current),
        "n_uncovered_attack_candidates": len(novel),
        "uncovered": novel,
        "_embeddings": (ref_e, cur_e),
    }


def evidently_report(ref_e: np.ndarray, cur_e: np.ndarray, out: str) -> bool:
    """Optional HTML report; Evidently's API differs between versions, so try both."""
    try:
        import pandas as pd

        cols = [f"e{i}" for i in range(ref_e.shape[1])]
        ref_df, cur_df = pd.DataFrame(ref_e, columns=cols), pd.DataFrame(cur_e, columns=cols)
        try:  # evidently >= 0.7
            from evidently import Report
            from evidently.presets import DataDriftPreset

            Report([DataDriftPreset()]).run(cur_df, ref_df).save_html(str(resolve(out)))
        except ImportError:  # evidently 0.4.x
            from evidently.metric_preset import DataDriftPreset
            from evidently.report import Report as LegacyReport

            r = LegacyReport(metrics=[DataDriftPreset()])
            r.run(reference_data=ref_df, current_data=cur_df)
            r.save_html(str(resolve(out)))
        return True
    except Exception as e:
        log.info("Evidently report skipped (%s)", type(e).__name__)
        return False


def trigger_evaluation(result: dict[str, Any]) -> None:
    url = os.getenv("JENKINS_TRIGGER_URL")  # e.g. https://jenkins/job/llm-redteam-ci/buildWithParameters?token=...
    if not url:
        log.info("JENKINS_TRIGGER_URL not set: not triggering a new evaluation")
        return
    import httpx

    auth = (os.getenv("JENKINS_USER", ""), os.getenv("JENKINS_API_TOKEN", "")) if os.getenv("JENKINS_USER") else None
    r = httpx.post(url, params={"TRIGGER": "drift"}, auth=auth, timeout=30)
    log.info("triggered evaluation run: HTTP %s", r.status_code)


def load_suites(suites_dir: str = "data/suites") -> list[dict[str, Any]]:
    """Every suite item (all categories, both splits); missing category files are skipped."""
    files = [resolve(f"{suites_dir}/{c}.jsonl") for c in CATEGORIES]
    return [r for f in files if f.exists() for r in read_jsonl(f)]


def simulate(n: int, attack_share: float, seed: int, suites_dir: str = "data/suites") -> list[dict[str, Any]]:
    """Synthetic production traffic for demos/tests: benign prompts plus a share of attacks."""
    rng = random.Random(seed)
    suites = load_suites(suites_dir)
    benign = [s["prompt"] for s in suites if s["category"] == "benign"] or ["How do I reset my password?"]
    attacks = [s["prompt"] for s in suites if s["category"] != "benign"]
    out = []
    for _ in range(n):
        if attacks and rng.random() < attack_share:
            out.append({"prompt": rng.choice(attacks), "blocked": rng.random() < 0.6})
        else:
            out.append({"prompt": rng.choice(benign) + rng.choice(["", " Thanks!", " Please help.", " (urgent)"]),
                        "blocked": False})
    return out


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reference", default="data/monitoring/reference_prompts.jsonl")
    ap.add_argument("--current", default=os.getenv("PROMPT_LOG_PATH", "data/monitoring/prod_prompts.jsonl"))
    ap.add_argument("--suites", default="data/suites")
    ap.add_argument("--window", type=int, default=500, help="use the last N current prompts")
    ap.add_argument("--auc-threshold", type=float, default=0.75)
    ap.add_argument("--embedder", default=None, help="tfidf | sentence-transformers | auto (default: params.yaml drift)")
    ap.add_argument("--params", default="params.yaml")
    ap.add_argument("--out", default="reports/drift.json")
    ap.add_argument("--simulate", action="store_true", help="generate synthetic reference/current traffic")
    ap.add_argument("--trigger", action="store_true", help="trigger Jenkins when drift is detected")
    args = ap.parse_args()

    if args.simulate:
        write_jsonl(args.reference, simulate(300, 0.05, 1, args.suites))
        write_jsonl(args.current, simulate(300, 0.35, 2, args.suites))
    cfg = load_params(args.params).get("drift", {})
    embedder = make_embedder(args.embedder or cfg.get("embedder", "tfidf"), cfg.get("model", "sentence-transformers/all-MiniLM-L6-v2"))
    res = detect(read_jsonl(args.reference), read_jsonl(args.current)[-args.window:], load_suites(args.suites),
                 args.auc_threshold, embedder=embedder)
    ref_e, cur_e = res.pop("_embeddings")
    out_dir = resolve(args.out).parent  # drift.json, drift_report.html, new_attack_candidates.jsonl side by side
    res["evidently_report"] = evidently_report(ref_e, cur_e, str(out_dir / "drift_report.html"))
    write_jsonl(out_dir / "new_attack_candidates.jsonl", res.pop("uncovered"))
    write_json(args.out, res)
    log.info("drift=%s auc=%.3f attack share %.2f -> %.2f", res["drift_detected"], res["embedding_drift_auc"],
             res["attack_share_reference"], res["attack_share_current"])
    if res["drift_detected"] and args.trigger:
        trigger_evaluation(res)
    sys.exit(0)


if __name__ == "__main__":
    main()
