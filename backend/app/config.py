"""Backend settings from environment variables. No secrets are hardcoded."""
from __future__ import annotations
import logging
import os
import secrets
from dataclasses import dataclass

log = logging.getLogger("fileguard.backend")


@dataclass(frozen=True)
class Settings:
    database_url: str
    secret_key: str
    enrollment_key: str
    bootstrap_admin_user: str
    bootstrap_admin_password: str
    token_ttl_minutes: int
    max_body_bytes: int
    cors_origins: list[str]


def load() -> Settings:
    key = os.environ.get("SECRET_KEY", "")
    if not key:
        key = secrets.token_hex(32)
        log.warning("SECRET_KEY not set; using an ephemeral key for this process")
    return Settings(
        database_url=os.environ.get("DATABASE_URL", "sqlite:///./data/backend.db"),
        secret_key=key,
        enrollment_key=os.environ.get("ENROLLMENT_KEY", ""),
        bootstrap_admin_user=os.environ.get("BOOTSTRAP_ADMIN_USER", "admin"),
        bootstrap_admin_password=os.environ.get("BOOTSTRAP_ADMIN_PASSWORD", ""),
        token_ttl_minutes=int(os.environ.get("TOKEN_TTL_MINUTES", "30")),
        max_body_bytes=int(os.environ.get("MAX_BODY_BYTES", "2000000")),
        cors_origins=[o for o in os.environ.get("CORS_ORIGINS", "http://localhost:5173").split(",") if o],
    )


settings = load()
