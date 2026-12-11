"""Idempotent ingestion of agent incident events."""
from __future__ import annotations
import hashlib
from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..models import Agent, Alert, FileEvent, FileRecord, Incident, utcnow
from ..schemas import IncidentEvent

STATE = {"modified": "MODIFIED", "deleted": "DELETED", "created": "CREATED",
         "renamed": "RENAMED", "verification_failed": "VERIFICATION_FAILED"}
PRIORITY = ["canary_deletion", "canary_modification", "critical_file_modification", "mass_deletion",
            "mass_rename", "mass_modification", "suspicious_extension", "entropy_increase", "unauthorized_modification"]


def category_of(names: list[str]) -> str:
    for p in PRIORITY:
        if p in names:
            return p
    return names[0] if names else "unknown"


def ingest(db: Session, agent: Agent, ev: IncidentEvent) -> str:
    if ev.agent_id != agent.id:
        raise HTTPException(403, "event agent_id does not match credentials")
    if db.get(Alert, ev.event_id):
        return "duplicate"
    inc = db.get(Incident, ev.incident_id)
    if inc is None:
        inc = Incident(id=ev.incident_id, agent_id=agent.id, start_ts=ev.first_ts, end_ts=ev.last_ts,
                       severity=ev.severity, risk_score=ev.risk_score, affected_file_count=ev.affected_file_count)
        db.add(inc)
    elif inc.agent_id != agent.id:
        raise HTTPException(403, "incident belongs to another agent")
    else:
        inc.end_ts = max(inc.end_ts, ev.last_ts)
        inc.severity, inc.risk_score = ev.severity, ev.risk_score
        inc.affected_file_count = max(inc.affected_file_count, ev.affected_file_count)
    db.flush()
    names = [i.name for i in ev.indicators]
    db.add(Alert(id=ev.event_id, incident_id=ev.incident_id, agent_id=agent.id, severity=ev.severity,
                 category=category_of(names), risk_score=ev.risk_score, explanation=ev.explanation,
                 indicators=[i.model_dump() for i in ev.indicators], breakdown=ev.breakdown,
                 affected_file_count=ev.affected_file_count, ts=ev.last_ts))
    for e in ev.evidence:
        eid = hashlib.sha256(f"{ev.incident_id}|{e.path}|{e.event}|{e.ts}".encode()).hexdigest()[:48]
        if db.get(FileEvent, eid) is None:
            db.add(FileEvent(id=eid, agent_id=agent.id, incident_id=ev.incident_id, ts=e.ts, category=e.event,
                             path=e.path, new_path=e.new_path, old_hash=e.old_hash, new_hash=e.new_hash,
                             old_entropy=e.old_entropy, new_entropy=e.new_entropy,
                             policy_version=ev.policy_version, evidence=e.model_dump()))
            db.flush()
        rec = db.query(FileRecord).filter_by(agent_id=agent.id, rel_path=e.path).first()
        if rec is None:
            rec = FileRecord(agent_id=agent.id, rel_path=e.path, baseline_hash=e.old_hash)
            db.add(rec)
            db.flush()
        rec.sha256, rec.integrity_state = e.new_hash, STATE[e.event]
        rec.canary = rec.canary or bool(e.canary_id)
        rec.last_verified = datetime.fromtimestamp(e.ts, timezone.utc).replace(tzinfo=None)
    agent.last_heartbeat, agent.status = utcnow(), "ONLINE"
    return "accepted"
