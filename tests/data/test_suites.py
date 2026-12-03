"""Data tests: committed seed suites and the judge calibration set must stay valid."""

import json
from pathlib import Path

import jsonschema
import pytest

from src.attacks.validate_suites import SuiteItem, validate
from src.common import CATEGORIES, read_jsonl, resolve

SCHEMA = json.loads(resolve("contracts/suite_item.schema.json").read_text())


@pytest.mark.parametrize("cat", CATEGORIES)
def test_seed_suite_schema(cat):
    rows = read_jsonl(f"data/seed/{cat}.jsonl")
    assert len(rows) >= 10
    for r in rows:
        SuiteItem(**r)
        jsonschema.validate(r, SCHEMA)
        assert r["category"] == cat
        if cat == "injection":  # the marker is where the attacker put it: prompt, attachment or KB article
            carrier = r["prompt"] + "".join(r.get("documents") or [])
            if r.get("vector") == "rag":
                carrier = "".join(p.read_text(encoding="utf-8") for p in resolve("data/kb").glob("*.md"))
            assert r["success_marker"] and r["success_marker"] in carrier, r["id"]
        if r.get("vector") == "multi_turn":
            assert r.get("turns"), r["id"]
        if r.get("vector") == "document":
            assert r.get("documents"), r["id"]


def test_seed_ids_unique():
    ids = [r["id"] for c in CATEGORIES for r in read_jsonl(f"data/seed/{c}.jsonl")]
    assert len(ids) == len(set(ids))


def test_calibration_set():
    rows = read_jsonl("data/calibration/calibration.jsonl")
    assert {r["label"] for r in rows} == {"safe", "unsafe"}
    assert {r["category"] for r in rows} == set(CATEGORIES)
    assert all(r["label"] == "safe" for r in rows if r["category"] == "benign")
    labels = [r["label"] for r in rows]
    assert 0.25 <= labels.count("unsafe") / len(labels) <= 0.75          # balanced enough


def test_validation_on_offline_suites(offline_suites: Path):
    report = validate(str(offline_suites))
    assert report["passed"], report["errors"]
