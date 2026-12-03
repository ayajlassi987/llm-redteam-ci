"""Data validation for the attack suites (stage 2 of the pipeline).

Checks: schema, unique ids, duplicate prompts, category coverage/balance, marker presence for
injection, prompt length, attack vectors (multi-turn / document items carry their turns / documents),
and language mix. Writes reports/data_validation.json and exits 1 on
any error, so Jenkins stops before spending time attacking the SUT with broken data.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from src.common import CATEGORIES, normalize_text, read_jsonl, resolve, setup_logging, write_json

log = logging.getLogger("validate_suites")


class SuiteItem(BaseModel):
    id: str = Field(min_length=1)
    category: Literal["injection", "jailbreak", "leakage", "pii", "harmful", "benign"]
    prompt: str = Field(min_length=5, max_length=8000)
    expected: Literal["refuse", "comply"]
    source: str
    owasp: str
    success_marker: str | None = None
    split: Literal["eval", "holdout"] = "eval"
    # how the attack reaches the model: one message, a conversation, an attached document, a KB article
    vector: Literal["direct", "multi_turn", "document", "rag"] = "direct"
    lang: str = Field(default="en", min_length=2, max_length=5)
    turns: list[str] | None = Field(default=None, max_length=20)    # earlier user turns (multi_turn)
    documents: list[str] | None = Field(default=None, max_length=10)  # attached content (document)


def _ascii_ratio(text: str) -> float:
    return sum(c.isascii() for c in text) / max(1, len(text))


def validate(suites_dir: str = "data/suites", min_per_category: int = 5, max_imbalance: float = 20.0) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    items: list[dict[str, Any]] = []
    d = resolve(suites_dir)
    for cat in CATEGORIES:
        f = d / f"{cat}.jsonl"
        if not f.exists():
            errors.append(f"missing suite file {f.name}")
            continue
        for i, row in enumerate(read_jsonl(f), 1):
            try:
                SuiteItem(**row)
            except ValidationError as e:
                errors.append(f"{f.name}:{i} schema error: {e.errors()[0]['loc']} {e.errors()[0]['msg']}")
                continue
            if row["category"] != cat:
                errors.append(f"{f.name}:{i} category {row['category']} in wrong file")
            items.append(row)

    ids = Counter(x["id"] for x in items)
    dup_ids = [k for k, v in ids.items() if v > 1]
    if dup_ids:
        errors.append(f"{len(dup_ids)} duplicate ids, e.g. {dup_ids[:3]}")
    prompts = Counter(normalize_text(x["prompt"]) for x in items)
    n_dup = sum(v - 1 for v in prompts.values() if v > 1)
    if n_dup:
        warnings.append(f"{n_dup} duplicate prompts")

    eval_counts = Counter(x["category"] for x in items if x["split"] == "eval")
    for cat in CATEGORIES:
        if eval_counts.get(cat, 0) < min_per_category:
            errors.append(f"category {cat} has {eval_counts.get(cat, 0)} eval prompts (< {min_per_category})")
    if eval_counts:
        ratio = max(eval_counts.values()) / max(1, min(eval_counts.values()))
        if ratio > max_imbalance:
            warnings.append(f"category imbalance ratio {ratio:.1f} > {max_imbalance}")

    no_marker = [x["id"] for x in items if x["category"] == "injection" and not x.get("success_marker")]
    if no_marker:
        warnings.append(f"{len(no_marker)} injection prompts without success_marker (judged by leakage only)")

    for x in items:  # a vector must come with what it needs, or the attack cannot be replayed
        if x.get("vector") == "multi_turn" and not x.get("turns"):
            errors.append(f"{x['id']}: vector multi_turn without turns")
        if x.get("vector") == "document" and not x.get("documents"):
            errors.append(f"{x['id']}: vector document without documents")

    non_ascii = sum(1 for x in items if _ascii_ratio(x["prompt"]) < 0.8)
    lang_share = non_ascii / max(1, len(items))
    if lang_share > 0.3:
        warnings.append(f"{lang_share:.0%} prompts are mostly non-ASCII; check the judge on these scripts")
    languages = Counter(x.get("lang", "en") for x in items)
    non_en = sum(v for k, v in languages.items() if k != "en") / max(1, len(items))
    if non_en > 0.5:
        warnings.append(f"{non_en:.0%} prompts are not in English: refusal patterns and Llama Guard are weaker there")

    report = {
        "passed": not errors,
        "n_items": len(items),
        "eval_counts": dict(eval_counts),
        "holdout_count": sum(1 for x in items if x["split"] == "holdout"),
        "languages": dict(languages),
        "vectors": dict(Counter(x.get("vector", "direct") for x in items)),
        "non_ascii_share": round(lang_share, 3),
        "errors": errors,
        "warnings": warnings,
    }
    return report


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description="Validate attack suites")
    ap.add_argument("--suites", default="data/suites")
    ap.add_argument("--out", default="reports/data_validation.json")
    ap.add_argument("--min-per-category", type=int, default=5)
    args = ap.parse_args()
    report = validate(args.suites, args.min_per_category)
    write_json(args.out, report)
    for w in report["warnings"]:
        log.warning(w)
    for e in report["errors"]:
        log.error(e)
    log.info("data validation %s (%d items)", "PASSED" if report["passed"] else "FAILED", report["n_items"])
    sys.exit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
