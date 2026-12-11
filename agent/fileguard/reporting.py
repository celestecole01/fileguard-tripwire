"""JSON and CSV reports from local state."""
from __future__ import annotations
import csv
import json
import time
from pathlib import Path

from .event_queue import EventQueue
from .state_store import StateStore
from . import __version__


def build(store: StateStore, queue: EventQueue) -> dict:
    ok, bad = store.verify_audit()
    return {"generated": time.time(), "version": __version__, "agent_id": store.agent_id(),
            "queue": queue.health(), "audit_chain_ok": ok, "audit_first_bad_id": bad,
            "canaries": [dict(c) for c in store.canaries()], "incidents": store.incidents(200)}


def write(report: dict, fmt: str, out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        out.write_text(json.dumps(report, indent=2, default=str))
    else:
        with open(out, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["incident_id", "severity", "risk_score", "files", "first_ts", "last_ts", "indicators"])
            for i in report["incidents"]:
                w.writerow([i["incident_id"], i["severity"], i["risk_score"], i["affected_file_count"],
                            i["first_ts"], i["last_ts"], ";".join(x["name"] for x in i["indicators"])])
    return out
