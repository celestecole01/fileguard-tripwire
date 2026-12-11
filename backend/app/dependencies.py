"""Auth, RBAC, rate limiting, pagination and sorting helpers."""
from __future__ import annotations
import time
from collections import defaultdict, deque
from typing import Any

from fastapi import Depends, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .database import get_db
from .models import Agent, User, UserSession, utcnow
from .schemas import row
from .security import hash_token

bearer = HTTPBearer(auto_error=False)
RANK = {"viewer": 1, "analyst": 2, "admin": 3}


def _cred(c: HTTPAuthorizationCredentials | None) -> str:
    if c is None:
        raise HTTPException(401, "missing credentials", headers={"WWW-Authenticate": "Bearer"})
    return c.credentials


def current_user(c: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)) -> User:
    s = db.get(UserSession, hash_token(_cred(c)))
    if not s or s.revoked or s.expires < utcnow():
        raise HTTPException(401, "invalid or expired session")
    u = db.get(User, s.user_id)
    if not u or not u.active:
        raise HTTPException(401, "user inactive")
    return u


def require_role(minimum: str):
    def dep(u: User = Depends(current_user)) -> User:
        if RANK.get(u.role, 0) < RANK[minimum]:
            raise HTTPException(403, f"{minimum} role required")
        return u
    return dep


def current_agent(c: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)) -> Agent:
    a = db.scalars(select(Agent).where(Agent.token_hash == hash_token(_cred(c)))).first()
    if not a or a.revoked:
        raise HTTPException(401, "invalid agent credentials")
    return a


def make_limiter(limit: int, per_seconds: int):
    hits: dict[str, deque[float]] = defaultdict(deque)

    def dep(request: Request) -> None:
        key = request.client.host if request.client else "unknown"
        q, now = hits[key], time.time()
        while q and now - q[0] > per_seconds:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(429, "rate limit exceeded")
        q.append(now)

    dep.hits = hits  # type: ignore[attr-defined]
    return dep


login_limiter = make_limiter(10, 60)
ingest_limiter = make_limiter(300, 60)


def paginate(db: Session, stmt: Any, page: int, size: int) -> dict[str, Any]:
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    rows = db.scalars(stmt.offset((page - 1) * size).limit(size)).all()
    return {"items": [row(r) for r in rows], "total": total, "page": page, "size": size}


def apply_sort(stmt: Any, model: Any, sort: str, allowed: set[str], default: str) -> Any:
    name = (sort or default).lstrip("-")
    if name not in allowed:
        raise HTTPException(422, f"sort must be one of {sorted(allowed)}")
    col = getattr(model, name)
    return stmt.order_by(col.desc() if (sort or default).startswith("-") else col.asc())


class Page:
    def __init__(self, page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)) -> None:
        self.page, self.size = page, size
