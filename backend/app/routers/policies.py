"""Policy management. Invalid policies are rejected, never partially applied."""
from __future__ import annotations
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..dependencies import require_role
from ..models import Policy, User, utcnow
from ..schemas import PolicyIn, row
from ..security import audit

router = APIRouter(prefix="/api/policies", tags=["policies"])


def validate_body(b: dict[str, Any]) -> None:
    try:
        d, r = b["detection"], b["risk"]
        for k in ("window_seconds", "mass_modify_files", "mass_rename_files", "mass_delete_files"):
            if not isinstance(d[k], int) or isinstance(d[k], bool) or d[k] < 1:
                raise ValueError(f"detection.{k} must be a positive integer")
        s = r["severity"]
        if not s["low"] <= s["medium"] <= s["high"] <= s["critical"]:
            raise ValueError("severity boundaries must be ascending")
        for k, v in r["weights"].items():
            if not isinstance(v, int) or not 0 <= v <= 100:
                raise ValueError(f"risk weight {k} must be 0-100")
        if not b.get("roots"):
            raise ValueError("at least one monitored root is required")
        for root in b["roots"]:
            p = str(root.get("path", ""))
            if not p or ".." in p.replace("\\", "/").split("/") or p in ("/", "C:\\"):
                raise ValueError(f"unsafe root: {p!r}")
    except (KeyError, TypeError, AttributeError) as e:
        raise HTTPException(422, f"policy missing or malformed field: {e}") from e
    except ValueError as e:
        raise HTTPException(422, str(e)) from e


@router.get("")
def list_policies(_: User = Depends(require_role("viewer")), db: Session = Depends(get_db)):
    return [row(p) for p in db.scalars(select(Policy).order_by(Policy.name))]


@router.post("", status_code=201)
def create_policy(body: PolicyIn, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    validate_body(body.body)
    if db.scalars(select(Policy).where(Policy.name == body.name)).first():
        raise HTTPException(409, "policy name exists")
    p = Policy(name=body.name, body=body.body)
    db.add(p)
    audit(db, admin.username, "policy_create", body.name, new={"version": 1})
    db.commit()
    return row(p)


@router.put("/{policy_id}")
def update_policy(policy_id: int, body: PolicyIn, admin: User = Depends(require_role("admin")),
                  db: Session = Depends(get_db)):
    p = db.get(Policy, policy_id)
    if not p:
        raise HTTPException(404, "policy not found")
    validate_body(body.body)
    prev = {"version": p.version, "body": p.body}
    p.name, p.body, p.version, p.updated = body.name, body.body, p.version + 1, utcnow()
    audit(db, admin.username, "policy_update", p.name, prev, {"version": p.version, "body": body.body})
    db.commit()
    return row(p)
