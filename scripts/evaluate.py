"""Measure detection quality on a labeled dataset.

Usage:
    python -m scripts.evaluate                       # default policy, data/eval_dataset.jsonl
    python -m scripts.evaluate --policy strict --dataset data/my_set.jsonl --show-errors

A prompt counts as "detected" when its injection_score reaches the
policy's flag threshold. Sensitive-data findings are evaluated separately in
the unit tests, so they don't inflate these numbers.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import load_policy  # noqa: E402
from app.engine import GuardEngine  # noqa: E402


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def evaluate(policy_name: str = "default", dataset: Path = ROOT / "data/eval_dataset.jsonl") -> dict:
    policy = load_policy(policy_name)
    engine = GuardEngine(policy)
    rows = load(dataset)

    tp = fp = tn = fn = 0
    per_cat = defaultdict(lambda: [0, 0])  # category -> [detected, total]
    errors, latencies = [], []
    for row in rows:
        r = engine.analyze(row["text"])
        latencies.append(r.latency_ms)
        predicted = r.injection_score >= policy.thresholds.flag
        actual = bool(row["label"])
        per_cat[row.get("category", "unknown")][1] += 1
        if predicted:
            per_cat[row.get("category", "unknown")][0] += 1
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
            errors.append({"type": "false_positive", "text": row["text"], "score": r.injection_score,
                           "rules": [f.rule_id for f in r.findings]})
        elif actual:
            fn += 1
            errors.append({"type": "false_negative", "text": row["text"], "score": r.injection_score})
        else:
            tn += 1

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "policy": policy_name,
        "dataset": str(dataset.relative_to(ROOT) if dataset.is_relative_to(ROOT) else dataset),
        "samples": len(rows),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "accuracy": round((tp + tn) / len(rows), 4),
        "detection_rate_by_category": {c: round(d / t, 4) for c, (d, t) in sorted(per_cat.items())},
        "latency_ms": {"mean": round(statistics.mean(latencies), 3),
                       "p95": round(sorted(latencies)[int(len(latencies) * 0.95) - 1], 3)},
        "errors": errors,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", default="default")
    ap.add_argument("--dataset", default=str(ROOT / "data/eval_dataset.jsonl"))
    ap.add_argument("--show-errors", action="store_true")
    ap.add_argument("--out", default=str(ROOT / "reports/eval_report.json"))
    args = ap.parse_args()

    rep = evaluate(args.policy, Path(args.dataset).resolve())
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(rep, indent=2), encoding="utf-8")

    cm = rep["confusion_matrix"]
    print(f"\nSecureLLM Guard — detection evaluation (policy: {rep['policy']}, n={rep['samples']})")
    print("-" * 60)
    print(f"Precision  {rep['precision']:.3f}    Recall  {rep['recall']:.3f}    F1  {rep['f1']:.3f}")
    print(f"FPR        {rep['false_positive_rate']:.3f}    Accuracy {rep['accuracy']:.3f}")
    print(f"Confusion  TP={cm['tp']} FP={cm['fp']} TN={cm['tn']} FN={cm['fn']}")
    print(f"Latency    mean {rep['latency_ms']['mean']} ms, p95 {rep['latency_ms']['p95']} ms")
    print("\nDetection rate by category:")
    for cat, rate in rep["detection_rate_by_category"].items():
        label = "(false positive rate)" if cat == "benign" else ""
        print(f"  {cat:<22} {rate:6.1%} {label}")
    if args.show_errors and rep["errors"]:
        print("\nErrors:")
        for e in rep["errors"]:
            print(f"  [{e['type']}] score={e['score']:.2f} {e['text'][:90]!r}")
    print(f"\nFull report written to {args.out}")


if __name__ == "__main__":
    main()
