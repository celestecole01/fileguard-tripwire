"""Alerts."""
from __future__ import annotations
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..dependencies import Page, apply_sort, paginate, require_role
from ..models import Alert, User
from ..schemas import row
from ..services import alert_service

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


@router.get("")
def list_alerts(severity: Optional[str] = None, agent_id: Optional[str] = None, acknowledged: Optional[bool] = None,
                category: Optional[str] = None, q: Optional[str] = None, ts_from: Optional[float] = None,
                ts_to: Optional[float] = None, sort: str = "-ts", p: Page = Depends(),
                _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    s = alert_service.build_query(severity, agent_id, acknowledged, category, q, ts_from, ts_to)
    s = apply_sort(s, Alert, sort, {"ts", "severity", "risk_score", "category"}, "-ts")
    return paginate(db, s, p.page, p.size)


@router.get("/{alert_id}")
def get_alert(alert_id: str, _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    a = db.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "alert not found")
    return row(a)


@router.patch("/{alert_id}/acknowledge")
def acknowledge(alert_id: str, user: User = Depends(require_role("analyst")), db: Session = Depends(get_db)):
    return row(alert_service.acknowledge(db, alert_id, user))
