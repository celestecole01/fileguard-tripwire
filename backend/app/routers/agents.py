"""Agent registration, heartbeat and revocation. Agents use per-agent bearer tokens."""
from __future__ import annotations
import hmac

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..dependencies import current_agent, require_role
from ..models import Agent, AnalysisJob, User, utcnow
from ..schemas import AgentRegister, Heartbeat, row
from ..security import audit, hash_token, new_token
from ..services.metrics_service import agent_status

router = APIRouter(prefix="/api/agents", tags=["agents"])


def _out(a: Agent) -> dict:
    d = row(a)
    d["status"] = agent_status(a)
    return d


@router.get("")
def list_agents(_: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    return [_out(a) for a in db.scalars(select(Agent).order_by(Agent.hostname))]


@router.post("/register", status_code=201)
def register(body: AgentRegister, x_enrollment_key: str = Header(default=""), db: Session = Depends(get_db)):
    if not settings.enrollment_key:
        raise HTTPException(503, "agent registration disabled (ENROLLMENT_KEY not set)")
    if not hmac.compare_digest(x_enrollment_key, settings.enrollment_key):
        audit(db, "anonymous", "agent_register_denied", body.agent_id)
        db.commit()
        raise HTTPException(401, "invalid enrollment key")
    if db.get(Agent, body.agent_id):
        raise HTTPException(409, "agent already registered; rotate its token instead")
    tok = new_token()
    db.add(Agent(id=body.agent_id, hostname=body.hostname, os=body.os, version=body.version, token_hash=hash_token(tok)))
    audit(db, "agent:" + body.agent_id, "agent_register", body.hostname)
    db.commit()
    return {"agent_id": body.agent_id, "token": tok, "note": "store this token now; it is not shown again"}


@router.post("/heartbeat")
def heartbeat(body: Heartbeat, agent: Agent = Depends(current_agent), db: Session = Depends(get_db)):
    for k, v in body.model_dump(exclude_none=True).items():
        setattr(agent, k, v)
    agent.last_heartbeat, agent.status = utcnow(), "ONLINE"
    jobs = db.scalars(select(AnalysisJob).where(AnalysisJob.agent_id == agent.id, AnalysisJob.status == "PENDING")).all()
    db.commit()
    return {"ok": True, "pending_jobs": [{"id": j.id, "type": j.job_type} for j in jobs]}


@router.get("/{agent_id}")
def get_agent(agent_id: str, _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    a = db.get(Agent, agent_id)
    if not a:
        raise HTTPException(404, "agent not found")
    return _out(a)


@router.post("/{agent_id}/revoke")
def revoke(agent_id: str, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    a = db.get(Agent, agent_id)
    if not a:
        raise HTTPException(404, "agent not found")
    a.revoked, a.status = True, "REVOKED"
    audit(db, admin.username, "agent_revoke", agent_id)
    db.commit()
    return {"ok": True}


@router.post("/{agent_id}/rotate")
def rotate(agent_id: str, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    a = db.get(Agent, agent_id)
    if not a:
        raise HTTPException(404, "agent not found")
    tok = new_token()
    a.token_hash, a.revoked = hash_token(tok), False
    audit(db, admin.username, "agent_token_rotate", agent_id)
    db.commit()
    return {"agent_id": agent_id, "token": tok}
