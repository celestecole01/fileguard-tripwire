"""Backend settings from environment variables. No secrets are hardcoded.

Sessions and agent tokens are random values stored only as SHA-256 hashes, and passwords use Argon2id, so no
application signing key is needed.
"""
from __future__ import annotations
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str
    enrollment_key: str
    bootstrap_admin_user: str
    bootstrap_admin_password: str
    token_ttl_minutes: int
    max_body_bytes: int
    cors_origins: list[str]


def load() -> Settings:
    return Settings(
        database_url=os.environ.get("DATABASE_URL", "sqlite:///./data/backend.db"),
        enrollment_key=os.environ.get("ENROLLMENT_KEY", ""),
        bootstrap_admin_user=os.environ.get("BOOTSTRAP_ADMIN_USER", "admin"),
        bootstrap_admin_password=os.environ.get("BOOTSTRAP_ADMIN_PASSWORD", ""),
        token_ttl_minutes=int(os.environ.get("TOKEN_TTL_MINUTES", "30")),
        max_body_bytes=int(os.environ.get("MAX_BODY_BYTES", "2000000")),
        cors_origins=[o for o in os.environ.get("CORS_ORIGINS", "http://localhost:5173").split(",") if o],
    )


settings = load()
