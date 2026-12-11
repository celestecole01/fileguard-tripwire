"""File integrity records and admin-requested jobs."""
from __future__ import annotations
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..dependencies import Page, apply_sort, paginate, require_role
from ..models import AnalysisJob, FileRecord, User
from ..schemas import JobIn, row
from ..security import audit

router = APIRouter(prefix="/api/files", tags=["files"])


@router.get("")
def list_files(agent_id: Optional[str] = None, state: Optional[str] = None, canary: Optional[bool] = None,
               q: Optional[str] = None, sort: str = "-last_verified", p: Page = Depends(),
               _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    s = select(FileRecord)
    if agent_id:
        s = s.where(FileRecord.agent_id == agent_id)
    if state:
        s = s.where(FileRecord.integrity_state == state.upper())
    if canary is not None:
        s = s.where(FileRecord.canary == canary)
    if q:
        s = s.where(FileRecord.rel_path.ilike(f"%{q}%"))
    s = apply_sort(s, FileRecord, sort, {"rel_path", "last_verified", "integrity_state"}, "-last_verified")
    return paginate(db, s, p.page, p.size)


@router.get("/integrity/summary")
def integrity_summary(_: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    return dict(db.execute(select(FileRecord.integrity_state, func.count()).group_by(FileRecord.integrity_state)).all())


@router.get("/{file_id}")
def get_file(file_id: int, _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    f = db.get(FileRecord, file_id)
    if not f:
        raise HTTPException(404, "file not found")
    return row(f)


def _job(kind: str, body: JobIn, admin: User, db: Session) -> dict:
    j = AnalysisJob(job_type=kind, agent_id=body.agent_id, params={"paths": body.paths, "reason": body.reason},
                    requested_by=admin.username)
    db.add(j)
    audit(db, admin.username, f"job_{kind}", body.agent_id or "all", new={"reason": body.reason})
    db.commit()
    return {"job_id": j.id, "status": j.status,
            "note": "recorded as a request; the agent does not yet execute remote jobs (run the CLI locally)"}


@router.post("/scan", status_code=202)
def request_scan(body: JobIn, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    return _job("scan", body, admin, db)


@router.post("/baseline/verify", status_code=202)
def request_verify(body: JobIn, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    return _job("baseline_verify", body, admin, db)


@router.post("/baseline/approve", status_code=202)
def request_approve(body: JobIn, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    if not body.reason.strip():
        raise HTTPException(422, "approval reason is required")
    return _job("baseline_approve", body, admin, db)
