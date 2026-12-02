"""Security event logging (SQLite). Raw prompts are never stored."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

from app.models import AnalyzeResponse

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id    TEXT NOT NULL,
    ts            TEXT NOT NULL,
    user_id       TEXT,
    app_id        TEXT,
    policy        TEXT,
    action        TEXT NOT NULL,
    risk_score    REAL NOT NULL,
    risk_level    TEXT NOT NULL,
    categories    TEXT,
    rule_ids      TEXT,
    entities      TEXT,
    prompt_sha256 TEXT,
    prompt_preview TEXT,
    explanation   TEXT,
    latency_ms    REAL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);
"""


class EventStore:
    def __init__(self, path: str | None = None):
        self.path = path or os.getenv("GUARD_DB_PATH", "data/events.db")
        if self.path != ":memory:":
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def log(self, r: AnalyzeResponse, user_id: str | None, app_id: str | None, store_preview: bool) -> None:
        preview = None
        if store_preview:
            # Only the masked version; blocked prompts get a placeholder
            preview = (r.sanitized_prompt or "[blocked — not stored]")[:200]
        row = (
            r.request_id, datetime.now(timezone.utc).isoformat(), user_id, app_id, r.policy, r.action,
            r.risk_score, r.risk_level,
            json.dumps(sorted({f.category for f in r.findings})),
            json.dumps(sorted({f.rule_id for f in r.findings})),
            json.dumps(sorted({s.entity for s in r.sensitive_data})),
            r.prompt_sha256, preview, r.explanation, r.latency_ms,
        )
        with self._lock:
            self._conn.execute(
                "INSERT INTO events (request_id, ts, user_id, app_id, policy, action, risk_score, risk_level,"
                " categories, rule_ids, entities, prompt_sha256, prompt_preview, explanation, latency_ms)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", row)
            self._conn.commit()

    def recent(self, limit: int = 50, action: str | None = None) -> list[dict]:
        q, args = "SELECT * FROM events", []
        if action:
            q += " WHERE action = ?"
            args.append(action)
        q += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._conn.execute(q, args).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            for k in ("categories", "rule_ids", "entities"):
                d[k] = json.loads(d[k] or "[]")
            out.append(d)
        return out

    def stats(self, hours: int = 24) -> dict:
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        with self._lock:
            rows = self._conn.execute(
                "SELECT action, risk_score, categories, entities, latency_ms, ts FROM events WHERE ts >= ?",
                (since,)).fetchall()
        by_action = {"allow": 0, "flag": 0, "sanitize": 0, "block": 0}
        by_category: dict[str, int] = {}
        by_entity: dict[str, int] = {}
        hourly: dict[str, int] = {}
        latencies = []
        for r in rows:
            by_action[r["action"]] = by_action.get(r["action"], 0) + 1
            for c in json.loads(r["categories"] or "[]"):
                by_category[c] = by_category.get(c, 0) + 1
            for e in json.loads(r["entities"] or "[]"):
                by_entity[e] = by_entity.get(e, 0) + 1
            if r["action"] in ("flag", "block"):
                hour = r["ts"][:13]
                hourly[hour] = hourly.get(hour, 0) + 1
            latencies.append(r["latency_ms"])
        latencies.sort()
        total = len(rows)
        return {
            "window_hours": hours,
            "total_requests": total,
            "by_action": by_action,
            "threat_rate": round((by_action["flag"] + by_action["block"]) / total, 4) if total else 0.0,
            "by_category": dict(sorted(by_category.items(), key=lambda kv: -kv[1])),
            "by_entity": dict(sorted(by_entity.items(), key=lambda kv: -kv[1])),
            "threats_by_hour": dict(sorted(hourly.items())),
            "latency_ms_p50": latencies[total // 2] if total else 0,
            "latency_ms_p95": latencies[min(total - 1, int(total * 0.95))] if total else 0,
        }
