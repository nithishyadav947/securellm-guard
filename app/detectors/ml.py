"""Optional ML classifier (TF-IDF + logistic regression).

Disabled by default. Train with `python -m scripts.train_classifier`, then set
`ml.enabled: true` in the policy. Any JSONL file of {"text", "label"} rows can be
used for training; the bundled seed set is small and only meant to show the
pipeline end to end.
"""
from __future__ import annotations

import logging
from pathlib import Path

log = logging.getLogger("securellm.ml")


class MLClassifier:
    def __init__(self, model_path: str):
        self.model = None
        path = Path(model_path)
        if not path.exists():
            log.warning("ML model not found at %s; ML scoring disabled", path)
            return
        try:
            import joblib
            self.model = joblib.load(path)
        except Exception as exc:  # noqa: BLE001 - never let the optional model break the API
            log.error("Failed to load ML model: %s", exc)

    @property
    def available(self) -> bool:
        return self.model is not None

    def score(self, text: str) -> float | None:
        if not self.model:
            return None
        return round(float(self.model.predict_proba([text])[0][1]), 4)
