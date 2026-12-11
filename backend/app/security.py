"""Argon2id passwords, opaque tokens (only hashes stored), hash-chained audit log."""
from __future__ import annotations
import hashlib
import json
import secrets
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditLog

_ph = PasswordHasher()  # argon2-cffi defaults to Argon2id


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(pw: str, hashed: str) -> bool:
    try:
        return _ph.verify(hashed, pw)
    except (VerifyMismatchError, InvalidHashError):
        return False


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def audit(db: Session, actor: str, action: str, target: str = "",
          prev: dict[str, Any] | None = None, new: dict[str, Any] | None = None) -> None:
    """Append to the hash-chained audit log. Caller commits. Never pass secrets here."""
    last = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).first()
    prev_hash = last.hash if last else "0" * 64
    rec = AuditLog(actor=actor, action=action, target=target, prev_state=prev, new_state=new,
                   prev_hash=prev_hash, hash="")
    db.add(rec)
    db.flush()
    payload = json.dumps([prev_hash, rec.id, actor, action, target, prev, new], sort_keys=True, default=str)
    rec.hash = hashlib.sha256(payload.encode()).hexdigest()
