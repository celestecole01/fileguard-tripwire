"""Dashboard user authentication."""
from __future__ import annotations
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..dependencies import bearer, current_user, login_limiter, require_role
from ..models import User, UserSession, utcnow
from ..schemas import LoginIn, UserCreate
from ..security import audit, hash_password, hash_token, new_token, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db), _: None = Depends(login_limiter)):
    u = db.scalars(select(User).where(User.username == body.username)).first()
    if not u or not u.active or not verify_password(body.password, u.password_hash):
        audit(db, body.username[:64], "login_failure", request.client.host if request.client else "")
        db.commit()
        raise HTTPException(401, "invalid username or password")
    tok = new_token()
    db.add(UserSession(token_hash=hash_token(tok), user_id=u.id,
                       expires=utcnow() + timedelta(minutes=settings.token_ttl_minutes)))
    audit(db, u.username, "login_success")
    db.commit()
    return {"access_token": tok, "token_type": "bearer", "expires_in": settings.token_ttl_minutes * 60, "role": u.role}


@router.post("/logout")
def logout(c: HTTPAuthorizationCredentials = Depends(bearer), u: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(UserSession, hash_token(c.credentials))
    if s:
        s.revoked = True
    audit(db, u.username, "logout")
    db.commit()
    return {"ok": True}


@router.get("/me")
def me(u: User = Depends(current_user)):
    return {"id": u.id, "username": u.username, "role": u.role}


@router.post("/users", status_code=201)
def create_user(body: UserCreate, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    if db.scalars(select(User).where(User.username == body.username)).first():
        raise HTTPException(409, "username exists")
    db.add(User(username=body.username, password_hash=hash_password(body.password), role=body.role))
    audit(db, admin.username, "user_create", body.username, new={"role": body.role})
    db.commit()
    return {"username": body.username, "role": body.role}
