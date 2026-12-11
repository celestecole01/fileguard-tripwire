"""Pydantic request schemas and a generic row serializer."""
from __future__ import annotations
import re
import time
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator

HEX64 = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")
SEV = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def row(obj: Any, exclude: tuple[str, ...] = ("password_hash", "token_hash")) -> dict[str, Any]:
    return {c.name: getattr(obj, c.name) for c in obj.__table__.columns if c.name not in exclude}


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=256)
    role: Literal["admin", "analyst", "viewer"]


class AgentRegister(BaseModel):
    agent_id: str
    hostname: str = Field(min_length=1, max_length=255)
    os: str = Field(default="", max_length=255)
    version: str = Field(default="", max_length=32)

    @field_validator("agent_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        if not UUID_RE.match(v):
            raise ValueError("agent_id must be a UUID")
        return v


class Heartbeat(BaseModel):
    hostname: Optional[str] = None
    os: Optional[str] = None
    version: Optional[str] = None
    queue_depth: int = Field(default=0, ge=0)
    monitored_dirs: int = Field(default=0, ge=0)
    protected_files: int = Field(default=0, ge=0)
    watcher_healthy: bool = True


class Indicator(BaseModel):
    name: str = Field(max_length=64)
    observed: float
    threshold: float
    detail: str = Field(default="", max_length=500)


class Evidence(BaseModel):
    path: str = Field(max_length=1024)
    directory: str = Field(default="", max_length=1024)
    event: Literal["modified", "created", "deleted", "renamed", "verification_failed"]
    ts: float
    old_hash: Optional[str] = None
    new_hash: Optional[str] = None
    old_entropy: Optional[float] = None
    new_entropy: Optional[float] = None
    new_path: Optional[str] = Field(default=None, max_length=1024)
    canary_id: Optional[str] = None
    error: Optional[str] = Field(default=None, max_length=500)

    @field_validator("path", "new_path")
    @classmethod
    def _safe_path(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        if v.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", v) or ".." in v.replace("\\", "/").split("/") or "\x00" in v:
            raise ValueError("path must be relative without traversal")
        return v

    @field_validator("old_hash", "new_hash")
    @classmethod
    def _hash(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not HEX64.match(v):
            raise ValueError("invalid sha256")
        return v


class IncidentEvent(BaseModel):
    event_id: str = Field(max_length=100)
    type: Literal["incident"]
    agent_id: str
    agent_version: str = Field(default="", max_length=32)
    incident_id: str = Field(max_length=64)
    timestamp: float
    first_ts: float
    last_ts: float
    severity: SEV
    risk_score: int = Field(ge=0, le=100)
    breakdown: dict[str, int] = Field(default_factory=dict)
    indicators: list[Indicator] = Field(max_length=50)
    affected_file_count: int = Field(ge=0)
    directories: list[str] = Field(default_factory=list, max_length=500)
    evidence: list[Evidence] = Field(max_length=500)
    policy_version: int = 0
    explanation: dict[str, Any]

    @field_validator("last_ts", "first_ts", "timestamp")
    @classmethod
    def _ts(cls, v: float) -> float:
        if v > time.time() + 300 or v < 946684800:
            raise ValueError("timestamp out of range")
        return v


class IngestBatch(BaseModel):
    events: list[IncidentEvent] = Field(max_length=100)


class StatusIn(BaseModel):
    status: Literal["NEW", "INVESTIGATING", "ACKNOWLEDGED", "RESOLVED", "FALSE_POSITIVE"]
    resolution: str = Field(default="", max_length=2000)


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class JobIn(BaseModel):
    agent_id: Optional[str] = None
    paths: list[str] = Field(default_factory=list, max_length=1000)
    reason: str = Field(default="", max_length=500)


class PolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    body: dict[str, Any]
