"""Only the minimal liveness probe is public; detailed status needs a dashboard login."""
from __future__ import annotations


def test_health_is_still_public_and_minimal(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_system_status_requires_authentication(client):
    assert client.get("/api/system/status").status_code == 401
    assert client.get("/api/system/status", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_system_status_available_to_a_viewer(client, user_headers):
    r = client.get("/api/system/status", headers=user_headers("viewer"))
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and "database" in body and "version" in body


def test_agent_token_cannot_read_system_status(client, new_agent):
    _, agent_headers = new_agent()
    assert client.get("/api/system/status", headers=agent_headers).status_code == 401
