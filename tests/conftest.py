"""Fixtures for backend API, end-to-end and simulation tests.

The environment is configured BEFORE the backend is imported because settings are read at import time.
The test database is built through the Alembic migrations, exactly as a real deployment builds it.
Install both agent and backend requirements to run these tests.
"""
from __future__ import annotations
import os
import sys
import tempfile
import time
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_TMP = Path(tempfile.mkdtemp(prefix="fg_backend_test_"))
ADMIN_USER, ADMIN_PASSWORD, ENROLLMENT_KEY = "admin", "Test-Admin-Pass-123", "test-enrollment-key"
os.environ["DATABASE_URL"] = "sqlite:///" + (_TMP / "test.db").as_posix()
os.environ["ENROLLMENT_KEY"] = ENROLLMENT_KEY
os.environ["BOOTSTRAP_ADMIN_USER"] = ADMIN_USER
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = ADMIN_PASSWORD
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "agent")]

import sqlalchemy as sa  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from app import dbtools  # noqa: E402
from app.database import Base, engine  # noqa: E402
from app.dependencies import ingest_limiter, login_limiter  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_rate_limiters():
    login_limiter.hits.clear()
    ingest_limiter.hits.clear()


@pytest.fixture
def client():
    Base.metadata.drop_all(engine)
    with engine.begin() as conn:
        conn.execute(sa.text("DROP TABLE IF EXISTS alembic_version"))
    dbtools.migrate()
    with TestClient(app) as c:
        yield c


@pytest.fixture
def creds():
    return {"user": ADMIN_USER, "password": ADMIN_PASSWORD, "enrollment_key": ENROLLMENT_KEY}


@pytest.fixture
def login(client):
    def _login(username, password):
        r = client.post("/api/auth/login", json={"username": username, "password": password})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}
    return _login


@pytest.fixture
def admin(login):
    return login(ADMIN_USER, ADMIN_PASSWORD)


@pytest.fixture
def user_headers(client, admin, login):
    def _make(role):
        name, pw = f"{role}_user", "Longer-Password-1"
        r = client.post("/api/auth/users", json={"username": name, "password": pw, "role": role}, headers=admin)
        assert r.status_code == 201, r.text
        return login(name, pw)
    return _make


@pytest.fixture
def new_agent(client):
    def _new():
        aid = str(uuid.uuid4())
        r = client.post("/api/agents/register", headers={"X-Enrollment-Key": ENROLLMENT_KEY},
                        json={"agent_id": aid, "hostname": "lab-pc-01", "os": "test", "version": "1.0.0"})
        assert r.status_code == 201, r.text
        return aid, {"Authorization": f"Bearer {r.json()['token']}"}
    return _new


@pytest.fixture
def event_factory():
    def _make(agent_id, n=1, incident_id="inc-1", severity="HIGH", score=65, path="doc_00.txt",
              event="modified", ts=None):
        now = ts or time.time()
        return {"event_id": f"{incident_id}:{n}", "type": "incident", "agent_id": agent_id,
                "agent_version": "1.0.0", "incident_id": incident_id, "timestamp": now,
                "first_ts": now - 5, "last_ts": now, "severity": severity, "risk_score": score,
                "breakdown": {"mass_rename": 30},
                "indicators": [{"name": "mass_rename", "observed": 8, "threshold": 8, "detail": ""}],
                "affected_file_count": 1, "directories": [""],
                "evidence": [{"path": path, "directory": "", "event": event, "ts": now,
                              "old_hash": "a" * 64, "new_hash": "b" * 64, "old_entropy": 3.0, "new_entropy": 7.9}],
                "policy_version": 1, "explanation": {"summary": "test explanation"}}
    return _make
