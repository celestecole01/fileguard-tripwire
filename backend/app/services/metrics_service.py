"""Dashboard metrics computed from stored records only (no mock data)."""
from __future__ import annotations
import time
from collections import Counter, defaultdict
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Agent, Alert, FileEvent, FileRecord, Incident, utcnow

ONLINE_SECONDS = 120


def agent_status(a: Agent) -> str:
    if a.revoked:
        return "REVOKED"
    if not a.last_heartbeat:
        return "NEVER_SEEN"
    if (utcnow() - a.last_heartbeat).total_seconds() > ONLINE_SECONDS:
        return "OFFLINE"
    return "ONLINE" if a.watcher_healthy else "MONITORING_STOPPED"


def summary(db: Session) -> dict[str, Any]:
    agents = db.scalars(select(Agent)).all()
    states = dict(db.execute(select(FileRecord.integrity_state, func.count()).group_by(FileRecord.integrity_state)).all())
    return {
        "agents_total": len(agents),
        "agents_online": sum(agent_status(a) == "ONLINE" for a in agents),
        "protected_directories": sum(a.monitored_dirs for a in agents),
        "protected_files": sum(a.protected_files for a in agents),
        "file_states": states,
        "active_incidents": db.scalar(select(func.count()).select_from(Incident).where(
            Incident.status.in_(["NEW", "INVESTIGATING"]))),
        "high_critical_alerts": db.scalar(select(func.count()).select_from(Alert).where(
            Alert.severity.in_(["HIGH", "CRITICAL"]), Alert.acknowledged.is_(False))),
        "canary_alerts": db.scalar(select(func.count()).select_from(Alert).where(Alert.category.like("canary%"))),
        "latest_verification": db.scalar(select(func.max(FileRecord.last_verified))),
    }


def file_activity(db: Session, hours: int) -> list[dict[str, Any]]:
    since = time.time() - hours * 3600
    buckets: dict[int, Counter] = defaultdict(Counter)
    for ts, cat in db.execute(select(FileEvent.ts, FileEvent.category).where(FileEvent.ts >= since)):
        buckets[int(ts // 3600) * 3600][cat] += 1
    return [{"bucket_ts": b, **dict(c)} for b, c in sorted(buckets.items())]


def threat_distribution(db: Session) -> dict[str, Any]:
    sev = dict(db.execute(select(Alert.severity, func.count()).group_by(Alert.severity)).all())
    ind: Counter = Counter()
    for (indicators,) in db.execute(select(Alert.indicators)):
        ind.update({i["name"] for i in indicators})
    per_agent = dict(db.execute(select(Incident.agent_id, func.count()).group_by(Incident.agent_id)).all())
    return {"severity": sev, "indicator_frequency": dict(ind), "incidents_per_agent": per_agent}


def integrity_history(db: Session, days: int) -> list[dict[str, Any]]:
    since = (utcnow() - timedelta(days=days)).timestamp()
    out: dict[str, Counter] = defaultdict(Counter)
    for ts, sev in db.execute(select(Incident.start_ts, Incident.severity).where(Incident.start_ts >= since)):
        out[time.strftime("%Y-%m-%d", time.gmtime(ts))][sev] += 1
    return [{"date": d, **dict(c)} for d, c in sorted(out.items())]


def agent_health(db: Session) -> list[dict[str, Any]]:
    return [{"id": a.id, "hostname": a.hostname, "os": a.os, "version": a.version, "status": agent_status(a),
             "last_heartbeat": a.last_heartbeat, "queue_depth": a.queue_depth,
             "watcher_healthy": a.watcher_healthy} for a in db.scalars(select(Agent))]
