"""Incident investigation."""
from __future__ import annotations
from typing import Optional

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..dependencies import Page, apply_sort, paginate, require_role
from ..models import FileEvent, Incident, User
from ..schemas import NoteIn, StatusIn, row
from ..services import incident_service

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


@router.get("")
def list_incidents(status: Optional[str] = None, severity: Optional[str] = None, agent_id: Optional[str] = None,
                   sort: str = "-start_ts", p: Page = Depends(), _: User = Depends(require_role("viewer")),
                   db: Session = Depends(get_db)):
    s = select(Incident)
    if status:
        s = s.where(Incident.status == status.upper())
    if severity:
        s = s.where(Incident.severity == severity.upper())
    if agent_id:
        s = s.where(Incident.agent_id == agent_id)
    s = apply_sort(s, Incident, sort, {"start_ts", "end_ts", "risk_score", "severity", "status"}, "-start_ts")
    return paginate(db, s, p.page, p.size)


@router.get("/{incident_id}")
def get_incident(incident_id: str, _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    inc = incident_service.get_or_404(db, incident_id)
    events = db.scalars(select(FileEvent).where(FileEvent.incident_id == incident_id).order_by(FileEvent.ts)).all()
    alerts = sorted(inc.alerts, key=lambda a: a.ts)
    return {**row(inc), "alerts": [row(a) for a in alerts], "timeline": [row(e) for e in events],
            "latest_explanation": alerts[-1].explanation if alerts else None}


@router.patch("/{incident_id}/status")
def set_status(incident_id: str, body: StatusIn, user: User = Depends(require_role("analyst")),
               db: Session = Depends(get_db)):
    return row(incident_service.set_status(db, incident_id, body.status, body.resolution, user))


@router.post("/{incident_id}/notes", status_code=201)
def add_note(incident_id: str, body: NoteIn, user: User = Depends(require_role("analyst")),
             db: Session = Depends(get_db)):
    return row(incident_service.add_note(db, incident_id, body.text, user))
