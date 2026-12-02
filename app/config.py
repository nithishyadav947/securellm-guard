"""Policy loading and validation."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, model_validator

Action = Literal["allow", "flag", "sanitize", "block"]
ACTION_RANK = {"allow": 0, "flag": 1, "sanitize": 2, "block": 3}

BASE_DIR = Path(__file__).resolve().parent.parent


class Thresholds(BaseModel):
    flag: float = Field(0.4, ge=0, le=1)
    block: float = Field(0.7, ge=0, le=1)

    @model_validator(mode="after")
    def check_order(self):
        if self.flag > self.block:
            raise ValueError("thresholds.flag must be <= thresholds.block")
        return self


class CustomRule(BaseModel):
    id: str
    pattern: str
    weight: float = Field(0.5, ge=0, le=1)
    category: str = "custom"
    severity: str = "medium"
    description: str = "Custom rule"


class InjectionConfig(BaseModel):
    enabled: bool = True
    disabled_rules: list[str] = []
    allowlist_phrases: list[str] = []
    custom_rules: list[CustomRule] = []


class MLConfig(BaseModel):
    enabled: bool = False
    model_path: str = "models/classifier.joblib"
    weight: float = Field(0.6, ge=0, le=1)
    # ML probabilities below this floor contribute nothing; above it they are rescaled to 0-1.
    min_confidence: float = Field(0.5, ge=0, lt=1)


class PIIConfig(BaseModel):
    enabled: bool = True
    entities: dict[str, Action] = {}


class LoggingConfig(BaseModel):
    store_prompt_preview: bool = True


class Policy(BaseModel):
    name: str = "default"
    version: int = 1
    thresholds: Thresholds = Thresholds()
    max_prompt_length: int = 20000
    injection: InjectionConfig = InjectionConfig()
    ml: MLConfig = MLConfig()
    pii: PIIConfig = PIIConfig()
    logging: LoggingConfig = LoggingConfig()


def policy_path(name: str) -> Path:
    if not name.replace("-", "").replace("_", "").isalnum():
        raise ValueError("Invalid policy name")
    return BASE_DIR / "policies" / f"{name}.yaml"


def load_policy(name: str | None = None) -> Policy:
    name = name or os.getenv("GUARD_POLICY", "default")
    with open(policy_path(name), encoding="utf-8") as fh:
        return Policy.model_validate(yaml.safe_load(fh))


def list_policies() -> list[str]:
    return sorted(p.stem for p in (BASE_DIR / "policies").glob("*.yaml"))
