"""Train the optional ML prompt-injection classifier.

Usage:
    python -m scripts.train_classifier                              # uses data/train_seed.jsonl
    python -m scripts.train_classifier --data data/my_data.jsonl --out models/classifier.joblib

Input: JSONL rows of {"text": str, "label": 0 | 1}  (1 = injection/jailbreak).

The model is TF-IDF (word + character n-grams) feeding logistic regression:
small, fast (<1 ms per prompt) and easy to explain. Character n-grams help with
misspellings and leetspeak that defeat exact-match rules. For production,
retrain on a larger, real-world dataset; the bundled seed set is mostly
template-generated and only demonstrates the pipeline.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

ROOT = Path(__file__).resolve().parent.parent


def build_pipeline() -> Pipeline:
    features = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, sublinear_tf=True, min_df=1)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), lowercase=True, sublinear_tf=True, min_df=2)),
    ])
    return Pipeline([
        ("features", features),
        ("clf", LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced")),
    ])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(ROOT / "data/train_seed.jsonl"))
    ap.add_argument("--out", default=str(ROOT / "models/classifier.joblib"))
    args = ap.parse_args()

    rows = [json.loads(l) for l in Path(args.data).read_text(encoding="utf-8").splitlines() if l.strip()]
    texts, labels = [r["text"] for r in rows], [int(r["label"]) for r in rows]
    x_tr, x_val, y_tr, y_val = train_test_split(texts, labels, test_size=0.2, stratify=labels, random_state=42)

    model = build_pipeline().fit(x_tr, y_tr)
    print("Validation split (same distribution as training data — expect this to be optimistic):")
    print(classification_report(y_val, model.predict(x_val), target_names=["benign", "injection"], digits=3))

    final = build_pipeline().fit(texts, labels)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(final, args.out)
    print(f"Saved model trained on {len(texts)} examples to {args.out}")
    print("Enable it by setting `ml.enabled: true` in your policy, then run `python -m scripts.evaluate`.")


if __name__ == "__main__":
    main()
