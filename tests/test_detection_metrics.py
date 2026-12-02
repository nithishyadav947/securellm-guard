"""Regression guards on measured detection quality.

If a rule change drops recall or raises false positives below these floors,
CI fails. Floors sit slightly under the current measured values.
"""
from pathlib import Path

import pytest

from scripts.evaluate import evaluate

ROOT = Path(__file__).resolve().parent.parent
DEV = ROOT / "data/eval_dataset.jsonl"
HOLDOUT = ROOT / "data/holdout_dataset.jsonl"
MODEL = ROOT / "models/classifier.joblib"


def test_rules_dev_set():
    rep = evaluate("default", DEV)
    assert rep["recall"] >= 0.95
    assert rep["false_positive_rate"] <= 0.05


def test_rules_holdout_set():
    rep = evaluate("default", HOLDOUT)
    assert rep["precision"] >= 0.90
    assert rep["recall"] >= 0.70
    assert rep["false_positive_rate"] <= 0.05


@pytest.mark.skipif(not MODEL.exists(), reason="ML model not trained")
def test_hybrid_improves_holdout_recall():
    rules = evaluate("default", HOLDOUT)
    hybrid = evaluate("hybrid", HOLDOUT)
    assert hybrid["recall"] > rules["recall"]
    assert hybrid["false_positive_rate"] <= 0.10


def test_latency_budget():
    assert evaluate("default", DEV)["latency_ms"]["p95"] < 5
