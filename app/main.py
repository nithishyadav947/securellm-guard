"""SecureLLM Guard — FastAPI application."""
from __future__ import annotations

import logging
import os
import secrets
from functools import lru_cache
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, RedirectResponse

from app import __version__
from app.config import list_policies, load_policy
from app.engine import GuardEngine
from app.models import AnalyzeRequest, AnalyzeResponse
from app.storage import EventStore

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("securellm")

app = FastAPI(
    title="SecureLLM Guard",
    version=__version__,
    description="Security layer for LLM applications: prompt injection detection, sensitive data masking, "
                "configurable policies and security event logging.",
)

STATIC = Path(__file__).parent / "static"
_state: dict = {"active_policy": os.getenv("GUARD_POLICY", "default")}


@lru_cache(maxsize=16)
def get_engine(policy_name: str) -> GuardEngine:
    return GuardEngine(load_policy(policy_name))


@lru_cache(maxsize=1)
def get_store() -> EventStore:
    return EventStore()


def require_api_key(x_api_key: str | None = Header(default=None)):
    """If GUARD_API_KEY is set, every /v1 call must send it in the X-API-Key header."""
    expected = os.getenv("GUARD_API_KEY")
    if expected and not (x_api_key and secrets.compare_digest(x_api_key, expected)):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


def _engine_for(name: str | None) -> GuardEngine:
    name = name or _state["active_policy"]
    if name not in list_policies():
        raise HTTPException(status_code=404, detail=f"Unknown policy '{name}'")
    return get_engine(name)


@app.get("/health")
def health():
    return {"status": "ok", "version": __version__, "active_policy": _state["active_policy"]}


@app.post("/v1/analyze", response_model=AnalyzeResponse, dependencies=[Depends(require_api_key)])
def analyze(req: AnalyzeRequest):
    """Inspect a prompt and return a risk score, explanation and recommended action."""
    engine = _engine_for(req.policy)
    result = engine.analyze(req.prompt)
    get_store().log(result, req.user_id, req.app_id, engine.policy.logging.store_prompt_preview)
    if result.action in ("flag", "block"):
        log.warning("security_event action=%s risk=%.2f rules=%s request_id=%s",
                    result.action, result.risk_score, [f.rule_id for f in result.findings], result.request_id)
    return result


@app.get("/v1/policies", dependencies=[Depends(require_api_key)])
def policies():
    return {"active": _state["active_policy"], "available": list_policies()}


@app.get("/v1/policies/{name}", dependencies=[Depends(require_api_key)])
def policy_detail(name: str):
    return _engine_for(name).policy.model_dump()


@app.post("/v1/policies/{name}/activate", dependencies=[Depends(require_api_key)])
def activate_policy(name: str):
    _engine_for(name)
    _state["active_policy"] = name
    return {"active": name}


@app.post("/v1/policies/reload", dependencies=[Depends(require_api_key)])
def reload_policies():
    """Re-read policy YAML files from disk without restarting."""
    get_engine.cache_clear()
    _engine_for(None)
    return {"reloaded": list_policies(), "active": _state["active_policy"]}


@app.get("/v1/events", dependencies=[Depends(require_api_key)])
def events(limit: int = Query(50, ge=1, le=500), action: str | None = Query(None, pattern="^(allow|flag|sanitize|block)$")):
    return get_store().recent(limit, action)


@app.get("/v1/stats", dependencies=[Depends(require_api_key)])
def stats(hours: int = Query(24, ge=1, le=24 * 30)):
    return get_store().stats(hours)


@app.get("/dashboard", include_in_schema=False)
def dashboard():
    return FileResponse(STATIC / "dashboard.html")


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/dashboard")
