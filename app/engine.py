"""Core analysis engine: combines detectors and applies the policy."""
from __future__ import annotations

import hashlib
import time
import uuid
from collections import Counter

from app.config import ACTION_RANK, BASE_DIR, Policy
from app.detectors.injection import InjectionDetector
from app.detectors.ml import MLClassifier
from app.detectors.pii import PIIDetector
from app.models import AnalyzeResponse, Finding, SensitiveDataFinding


def risk_level(score: float) -> str:
    if score >= 0.85:
        return "critical"
    if score >= 0.6:
        return "high"
    if score >= 0.3:
        return "medium"
    if score > 0:
        return "low"
    return "none"


class GuardEngine:
    def __init__(self, policy: Policy):
        self.policy = policy
        inj = policy.injection
        self.injection = InjectionDetector(
            disabled_rules=inj.disabled_rules,
            custom_rules=[r.model_dump() for r in inj.custom_rules],
            allowlist_phrases=inj.allowlist_phrases,
        )
        self.pii = PIIDetector(list(policy.pii.entities) or None)
        self.ml = None
        if policy.ml.enabled:
            path = policy.ml.model_path
            self.ml = MLClassifier(path if path.startswith("/") else str(BASE_DIR / path))

    def analyze(self, prompt: str) -> AnalyzeResponse:
        t0 = time.perf_counter()
        p = self.policy
        reasons: list[str] = []
        action = "allow"

        def escalate(new: str):
            nonlocal action
            if ACTION_RANK[new] > ACTION_RANK[action]:
                action = new

        # 1. Size limit
        if len(prompt) > p.max_prompt_length:
            escalate("block")
            reasons.append(f"Prompt length {len(prompt)} exceeds limit of {p.max_prompt_length} characters.")

        # 2. Prompt injection (rules + optional ML)
        findings: list[Finding] = []
        rule_score = 0.0
        if p.injection.enabled:
            res = self.injection.detect(prompt)
            rule_score = res.score
            findings = [Finding(**f.__dict__) for f in res.findings]

        ml_score = self.ml.score(prompt) if self.ml and self.ml.available else None
        risk = rule_score
        if ml_score is not None:
            floor = p.ml.min_confidence
            ml_contrib = max(0.0, (ml_score - floor) / (1 - floor))
            risk = 1 - (1 - rule_score) * (1 - ml_contrib * p.ml.weight)
        risk = round(risk, 4)
        injection_score = risk

        if risk >= p.thresholds.block:
            escalate("block")
        elif risk >= p.thresholds.flag:
            escalate("flag")

        if findings:
            cats = Counter(f.category for f in findings)
            top = sorted(findings, key=lambda f: -f.weight)[:3]
            reasons.append(
                f"Matched {len(findings)} injection pattern(s) in {', '.join(f'{c} ({n})' for c, n in cats.items())}: "
                + "; ".join(f"{f.rule_id} {f.description.lower()} — \"{f.evidence}\"" for f in top) + "."
            )
        if ml_score is not None:
            reasons.append(f"ML classifier injection probability: {ml_score:.2f}.")
        if risk >= p.thresholds.flag:
            bound = "block" if risk >= p.thresholds.block else "flag"
            reasons.append(f"Risk score {risk:.2f} is at or above the {bound} threshold "
                           f"({getattr(p.thresholds, bound):.2f}).")

        # 3. Sensitive data
        sensitive: list[SensitiveDataFinding] = []
        sanitized = prompt
        if p.pii.enabled:
            raw = self.pii.detect(prompt)
            to_mask = set()
            for f in raw:
                ent_action = p.pii.entities.get(f.entity, "sanitize")
                sensitive.append(SensitiveDataFinding(entity=f.entity, kind=f.kind, start=f.start, end=f.end,
                                                      preview=f.preview, action=ent_action))
                escalate(ent_action)
                if ent_action in ("sanitize", "block"):
                    to_mask.add(f.entity)
            if raw:
                sanitized = PIIDetector.mask(prompt, raw, to_mask)
                counts = Counter(f.entity for f in raw)
                blocked = sorted({s.entity for s in sensitive if s.action == "block"})
                msg = "Sensitive data detected: " + ", ".join(f"{e} x{n}" for e, n in counts.items()) + "."
                if blocked:
                    msg += f" Policy blocks prompts containing {', '.join(blocked)}."
                else:
                    msg += " Values were masked in sanitized_prompt."
                reasons.append(msg)

        # Overall risk also reflects sensitive data: a blocked secret is high risk even with no injection
        data_risk = 0.0
        if any(x.action == "block" for x in sensitive):
            data_risk = 0.9 if any(x.kind == "secret" for x in sensitive if x.action == "block") else 0.7
        elif sensitive:
            data_risk = 0.3
        if len(prompt) > p.max_prompt_length:
            data_risk = max(data_risk, 0.7)
        risk = max(risk, data_risk)

        if not reasons:
            reasons.append("No injection patterns or sensitive data detected.")

        recommendations = {
            "allow": "Forward the prompt to the LLM.",
            "flag": "Forward the prompt but queue it for human review; consider extra output filtering.",
            "sanitize": "Forward sanitized_prompt (not the original) to the LLM.",
            "block": "Reject the request and return a generic error to the user. Do not forward to the LLM.",
        }

        return AnalyzeResponse(
            request_id=str(uuid.uuid4()),
            action=action,
            risk_score=risk,
            risk_level=risk_level(risk),
            injection_score=injection_score,
            rule_score=rule_score,
            ml_score=ml_score,
            explanation=" ".join(reasons),
            recommendation=recommendations[action],
            findings=findings,
            sensitive_data=sensitive,
            sanitized_prompt=sanitized if action != "block" else None,
            prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest(),
            policy=p.name,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
