"""Durable SQLite outbox. Idempotent by event_id, bounded, survives restarts."""
from __future__ import annotations
import json
import logging
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

log = logging.getLogger("fileguard.queue")


class EventQueue:
    def __init__(self, db: Path, max_events: int = 50000) -> None:
        self.max = max_events
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(db, check_same_thread=False)
        self.conn.execute("CREATE TABLE IF NOT EXISTS queue(event_id TEXT PRIMARY KEY, payload TEXT, "
                          "created REAL, attempts INTEGER DEFAULT 0, sent INTEGER DEFAULT 0)")
        self.conn.commit()

    def enqueue(self, ev: dict[str, Any]) -> bool:
        with self.lock:
            cur = self.conn.execute("INSERT OR IGNORE INTO queue(event_id,payload,created) VALUES(?,?,?)",
                                    (ev["event_id"], json.dumps(ev, default=str), time.time()))
            self._trim()
            self.conn.commit()
            return cur.rowcount == 1

    def _trim(self) -> None:
        n = self.conn.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
        if n <= self.max:
            return
        over = n - self.max
        self.conn.execute("DELETE FROM queue WHERE event_id IN (SELECT event_id FROM queue WHERE sent=1 "
                          "ORDER BY created LIMIT ?)", (over,))
        n = self.conn.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
        if n > self.max:
            log.error("queue full: dropping %d oldest UNSENT events", n - self.max)
            self.conn.execute("DELETE FROM queue WHERE event_id IN (SELECT event_id FROM queue "
                              "ORDER BY created LIMIT ?)", (n - self.max,))

    def pending(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute("SELECT payload FROM queue WHERE sent=0 ORDER BY created LIMIT ?", (limit,))
            return [json.loads(r[0]) for r in rows]

    def mark_sent(self, ids: list[str]) -> None:
        with self.lock:
            self.conn.executemany("UPDATE queue SET sent=1 WHERE event_id=?", [(i,) for i in ids])
            self.conn.commit()

    def mark_failed(self, ids: list[str]) -> None:
        with self.lock:
            self.conn.executemany("UPDATE queue SET attempts=attempts+1 WHERE event_id=?", [(i,) for i in ids])
            self.conn.commit()

    def purge_sent(self, retention_days: int) -> None:
        with self.lock:
            self.conn.execute("DELETE FROM queue WHERE sent=1 AND created<?", (time.time() - retention_days * 86400,))
            self.conn.commit()

    def health(self) -> dict[str, int]:
        with self.lock:
            d = self.conn.execute("SELECT COUNT(*) FROM queue WHERE sent=0").fetchone()[0]
            t = self.conn.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
        return {"depth": d, "total": t, "max": self.max}
