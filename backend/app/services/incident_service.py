"""Incident workflow."""
from __future__ import annotations
import time

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..models import Incident, User
from ..security import audit


def get_or_404(db: Session, iid: str) -> Incident:
    inc = db.get(Incident, iid)
    if not inc:
        raise HTTPException(404, "incident not found")
    return inc


def set_status(db: Session, iid: str, status: str, resolution: str, user: User) -> Incident:
    inc = get_or_404(db, iid)
    prev = inc.status
    inc.status = status
    if status in ("RESOLVED", "FALSE_POSITIVE"):
        inc.resolution = resolution
    audit(db, user.username, "incident_status", iid, {"status": prev}, {"status": status})
    db.commit()
    return inc


def add_note(db: Session, iid: str, text: str, user: User) -> Incident:
    inc = get_or_404(db, iid)
    inc.notes = [*inc.notes, {"by": user.username, "ts": time.time(), "text": text}]
    audit(db, user.username, "incident_note", iid)
    db.commit()
    return inc
