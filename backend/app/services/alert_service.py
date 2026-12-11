"""Alert queries and acknowledgement."""
from __future__ import annotations
from typing import Optional

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Alert, User
from ..security import audit


def build_query(severity: Optional[str], agent_id: Optional[str], acknowledged: Optional[bool],
                category: Optional[str], q: Optional[str], ts_from: Optional[float], ts_to: Optional[float]):
    s = select(Alert)
    if severity:
        s = s.where(Alert.severity == severity.upper())
    if agent_id:
        s = s.where(Alert.agent_id == agent_id)
    if acknowledged is not None:
        s = s.where(Alert.acknowledged == acknowledged)
    if category:
        s = s.where(Alert.category == category)
    if q:
        s = s.where(Alert.category.ilike(f"%{q}%") | Alert.incident_id.ilike(f"%{q}%"))
    if ts_from is not None:
        s = s.where(Alert.ts >= ts_from)
    if ts_to is not None:
        s = s.where(Alert.ts <= ts_to)
    return s


def acknowledge(db: Session, alert_id: str, user: User) -> Alert:
    a = db.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "alert not found")
    a.acknowledged, a.acknowledged_by = True, user.username
    audit(db, user.username, "alert_acknowledge", alert_id)
    db.commit()
    return a
