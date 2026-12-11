"""Event ingestion (agent-authenticated) and event queries (user-authenticated)."""
from __future__ import annotations
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..dependencies import Page, apply_sort, current_agent, ingest_limiter, paginate, require_role
from ..models import Agent, FileEvent, User
from ..schemas import IngestBatch, row
from ..services import event_service

router = APIRouter(prefix="/api/events", tags=["events"])


@router.post("/ingest", status_code=202)
def ingest(batch: IngestBatch, agent: Agent = Depends(current_agent), db: Session = Depends(get_db),
           _: None = Depends(ingest_limiter)):
    result = {"accepted": 0, "duplicate": 0}
    for ev in batch.events:
        result[event_service.ingest(db, agent, ev)] += 1
    db.commit()
    return result


@router.get("")
def list_events(agent_id: Optional[str] = None, category: Optional[str] = None, incident_id: Optional[str] = None,
                sort: str = "-ts", p: Page = Depends(), _: User = Depends(require_role("viewer")),
                db: Session = Depends(get_db)):
    s = select(FileEvent)
    if agent_id:
        s = s.where(FileEvent.agent_id == agent_id)
    if category:
        s = s.where(FileEvent.category == category)
    if incident_id:
        s = s.where(FileEvent.incident_id == incident_id)
    s = apply_sort(s, FileEvent, sort, {"ts", "category", "path"}, "-ts")
    return paginate(db, s, p.page, p.size)


@router.get("/{event_id}")
def get_event(event_id: str, _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    e = db.get(FileEvent, event_id)
    if not e:
        raise HTTPException(404, "event not found")
    return row(e)
