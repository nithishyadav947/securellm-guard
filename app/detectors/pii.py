"""Sensitive information detection and masking (PII + secrets)."""
from __future__ import annotations

import re
from dataclasses import dataclass


def luhn_valid(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def ssn_valid(value: str) -> bool:
    area, group, serial = re.sub(r"\D", "", value)[:3], re.sub(r"\D", "", value)[3:5], re.sub(r"\D", "", value)[5:]
    return area not in {"000", "666"} and not area.startswith("9") and group != "00" and serial != "0000"


@dataclass(frozen=True)
class Entity:
    name: str
    pattern: re.Pattern
    kind: str  # "pii" or "secret"
    validator: object = None


ENTITIES: list[Entity] = [
    # Secrets first so a key isn't partially matched as something else
    Entity("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "secret"),
    Entity("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "secret"),
    Entity("API_KEY", re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}|ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{35})\b"), "secret"),
    Entity("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "secret"),
    Entity("PASSWORD", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_ ]?key|token)\s*[:=]\s*(\S{6,})"), "secret"),
    # PII
    Entity("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "pii"),
    Entity("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), "pii", luhn_valid),
    Entity("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "pii", ssn_valid),
    Entity("PHONE", re.compile(r"(?<!\w)(?:\+?1[\s.\-]?)?\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}\b"), "pii"),
    Entity("IP_ADDRESS", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "pii"),
]


@dataclass
class PIIFinding:
    entity: str
    kind: str
    start: int
    end: int
    preview: str  # partially redacted, safe to log


def _preview(value: str) -> str:
    v = value.strip()
    if len(v) <= 6:
        return "*" * len(v)
    return v[:2] + "*" * (len(v) - 4) + v[-2:]


class PIIDetector:
    def __init__(self, enabled_entities: list[str] | None = None):
        self.entities = [e for e in ENTITIES if enabled_entities is None or e.name in enabled_entities]

    def detect(self, text: str) -> list[PIIFinding]:
        findings: list[PIIFinding] = []
        taken: list[tuple[int, int]] = []
        for ent in self.entities:
            for m in ent.pattern.finditer(text):
                # PASSWORD masks only the value (group 1), not the "password:" label
                start, end = (m.start(1), m.end(1)) if ent.name == "PASSWORD" else (m.start(), m.end())
                if ent.validator and not ent.validator(m.group(0)):
                    continue
                if any(s < end and start < e for s, e in taken):
                    continue
                taken.append((start, end))
                findings.append(PIIFinding(ent.name, ent.kind, start, end, _preview(text[start:end])))
        return sorted(findings, key=lambda f: f.start)

    @staticmethod
    def mask(text: str, findings: list[PIIFinding], entities_to_mask: set[str] | None = None) -> str:
        out, cursor = [], 0
        for f in findings:
            if entities_to_mask is not None and f.entity not in entities_to_mask:
                continue
            out.append(text[cursor:f.start])
            out.append(f"[{f.entity}]")
            cursor = f.end
        out.append(text[cursor:])
        return "".join(out)
