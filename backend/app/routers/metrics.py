"""Dashboard metrics."""
from __future__ import annotations
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from ..database import get_db
from ..dependencies import require_role
from ..models import User
from ..services import metrics_service as m

router = APIRouter(prefix="/api/metrics", tags=["metrics"])


@router.get("/summary")
def summary(_: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    return m.summary(db)


@router.get("/file-activity")
def file_activity(hours: int = Query(24, ge=1, le=720), _: User = Depends(require_role("viewer")),
                  db: Session = Depends(get_db)):
    return m.file_activity(db, hours)


@router.get("/threat-distribution")
def threat_distribution(_: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    return m.threat_distribution(db)


@router.get("/integrity-history")
def integrity_history(days: int = Query(30, ge=1, le=365), _: User = Depends(require_role("viewer")),
                      db: Session = Depends(get_db)):
    return m.integrity_history(db, days)


@router.get("/agent-health")
def agent_health(_: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    return m.agent_health(db)
