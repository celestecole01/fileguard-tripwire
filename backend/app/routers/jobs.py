"""Analysis job records."""
from __future__ import annotations
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..dependencies import Page, paginate, require_role
from ..models import AnalysisJob, User
from ..schemas import row

router = APIRouter(prefix="/api/jobs", tags=["jobs"])


@router.get("")
def list_jobs(p: Page = Depends(), _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    return paginate(db, select(AnalysisJob).order_by(AnalysisJob.id.desc()), p.page, p.size)


@router.get("/{job_id}")
def get_job(job_id: int, _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    j = db.get(AnalysisJob, job_id)
    if not j:
        raise HTTPException(404, "job not found")
    return row(j)
