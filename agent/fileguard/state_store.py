"""Local SQLite state: agent identity, canaries, incidents, hash-chained audit log."""
from __future__ import annotations
import hashlib
import json
import sqlite3
import threading
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .canary import Canary

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS canaries(canary_id TEXT PRIMARY KEY, root TEXT, path TEXT, sha256 TEXT,
  created TEXT, directory TEXT, ctype TEXT, expected_state TEXT, enabled INTEGER, state TEXT DEFAULT 'TRUSTED');
CREATE TABLE IF NOT EXISTS incidents(incident_id TEXT PRIMARY KEY, agent_id TEXT, first_ts REAL, last_ts REAL,
  severity TEXT, score INTEGER, status TEXT DEFAULT 'NEW', payload TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT,
  target TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
"""


class StateStore:
    def __init__(self, path: Path) -> None:
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def meta_get(self, k: str) -> str | None:
        with self.lock:
            r = self.conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r["v"] if r else None

    def meta_set(self, k: str, v: str) -> None:
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, v))
            self.conn.commit()

    def agent_id(self) -> str:
        aid = self.meta_get("agent_id")
        if not aid:
            aid = str(uuid.uuid4())
            self.meta_set("agent_id", aid)
        return aid

    def audit(self, actor: str, action: str, target: str = "", detail: Any = None) -> str:
        with self.lock:
            row = self.conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else "0" * 64
            ts, d = time.time(), json.dumps(detail, sort_keys=True, default=str)
            h = hashlib.sha256("|".join([prev, str(ts), actor, action, target, d]).encode()).hexdigest()
            self.conn.execute("INSERT INTO audit(ts,actor,action,target,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?)",
                              (ts, actor, action, target, d, prev, h))
            self.conn.commit()
        return h

    def verify_audit(self) -> tuple[bool, int | None]:
        prev = "0" * 64
        with self.lock:
            for r in self.conn.execute("SELECT * FROM audit ORDER BY id"):
                exp = hashlib.sha256("|".join([prev, str(r["ts"]), r["actor"], r["action"],
                                               r["target"], r["detail"]]).encode()).hexdigest()
                if r["prev_hash"] != prev or r["hash"] != exp:
                    return False, r["id"]
                prev = r["hash"]
        return True, None

    def add_canary(self, c: Canary, root: str) -> None:
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO canaries VALUES(?,?,?,?,?,?,?,?,?,?)",
                              (c.canary_id, root, c.path, c.sha256, c.created, c.directory, c.ctype,
                               c.expected_state, int(c.enabled), "TRUSTED"))
            self.conn.commit()

    def canaries(self) -> list[sqlite3.Row]:
        with self.lock:
            return list(self.conn.execute("SELECT * FROM canaries"))

    def set_canary(self, canary_id: str, **kw: Any) -> None:
        with self.lock:
            for k, v in kw.items():
                if k in ("enabled", "state"):
                    self.conn.execute(f"UPDATE canaries SET {k}=? WHERE canary_id=?", (v, canary_id))
            self.conn.commit()

    def save_incident(self, ev: dict[str, Any]) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO incidents(incident_id,agent_id,first_ts,last_ts,severity,score,payload) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(incident_id) DO UPDATE SET last_ts=excluded.last_ts,severity=excluded.severity,"
                "score=excluded.score,payload=excluded.payload",
                (ev["incident_id"], ev["agent_id"], ev["first_ts"], ev["last_ts"], ev["severity"],
                 ev["risk_score"], json.dumps(ev, default=str)))
            self.conn.commit()

    def incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute("SELECT * FROM incidents ORDER BY last_ts DESC LIMIT ?", (limit,)).fetchall()
        return [dict(json.loads(r["payload"]), status=r["status"]) for r in rows]
