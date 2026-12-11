"""SQLAlchemy engine and session management."""
from __future__ import annotations
import os
from typing import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import settings

url = settings.database_url
if url.startswith("sqlite:///"):
    path = url.replace("sqlite:///", "", 1)
    if os.path.dirname(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)

engine = create_engine(url, pool_pre_ping=True,
                       connect_args={"check_same_thread": False} if url.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
