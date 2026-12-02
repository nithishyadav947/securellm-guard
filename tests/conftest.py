import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("GUARD_DB_PATH", ":memory:")

from app.config import load_policy  # noqa: E402
from app.engine import GuardEngine  # noqa: E402


@pytest.fixture(scope="session")
def engine():
    return GuardEngine(load_policy("default"))


@pytest.fixture()
def client(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app import main

    monkeypatch.setenv("GUARD_DB_PATH", str(tmp_path / "events.db"))
    monkeypatch.delenv("GUARD_API_KEY", raising=False)
    main.get_store.cache_clear()
    main.get_engine.cache_clear()
    main._state["active_policy"] = "default"
    with TestClient(main.app) as c:
        yield c
    main.get_store.cache_clear()
