"""Backend API tests: auth, RBAC, agents, ingestion, queries, policies, jobs, audit chain, storage security."""
from __future__ import annotations
import copy
import hashlib
import json
import time

import pytest

from app.database import SessionLocal
from app.models import AuditLog, User, UserSession

POLICY = {
    "roots": [{"path": "/srv/lab-data", "recursive": True}],
    "detection": {"window_seconds": 30, "mass_modify_files": 10, "mass_rename_files": 8, "mass_delete_files": 5},
    "risk": {"severity": {"low": 0, "medium": 30, "high": 60, "critical": 85}, "weights": {"mass_rename": 30}},
}


def ingest(client, headers, events):
    return client.post("/api/events/ingest", json={"events": events}, headers=headers)


# ---- authentication --------------------------------------------------------
def test_health_is_public(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_login_and_me(client, admin):
    r = client.get("/api/auth/me", headers=admin)
    assert r.status_code == 200 and r.json()["role"] == "admin"


def test_wrong_password_rejected(client):
    r = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert r.status_code == 401


@pytest.mark.parametrize("path", ["/api/agents", "/api/alerts", "/api/incidents", "/api/files", "/api/events",
                                  "/api/metrics/summary", "/api/policies", "/api/jobs"])
def test_unauthenticated_requests_rejected(client, path):
    assert client.get(path).status_code == 401


def test_logout_revokes_token(client, admin):
    assert client.post("/api/auth/logout", headers=admin).status_code == 200
    assert client.get("/api/auth/me", headers=admin).status_code == 401


def test_login_is_rate_limited(client):
    codes = [client.post("/api/auth/login", json={"username": "admin", "password": "x"}).status_code
             for _ in range(12)]
    assert codes[0] == 401 and 429 in codes


# ---- authorization ---------------------------------------------------------
def test_role_permissions(client, user_headers, new_agent, event_factory):
    viewer, analyst = user_headers("viewer"), user_headers("analyst")
    aid, ah = new_agent()
    assert ingest(client, ah, [event_factory(aid)]).status_code == 202
    assert client.get("/api/alerts", headers=viewer).status_code == 200
    assert client.patch("/api/alerts/inc-1:1/acknowledge", headers=viewer).status_code == 403
    r = client.patch("/api/alerts/inc-1:1/acknowledge", headers=analyst)
    assert r.status_code == 200 and r.json()["acknowledged"] is True
    assert r.json()["acknowledged_by"] == "analyst_user"
    body = {"username": "another_user", "password": "Longer-Password-1", "role": "viewer"}
    assert client.post("/api/auth/users", json=body, headers=analyst).status_code == 403


def test_user_creation_validation(client, admin, user_headers):
    user_headers("viewer")
    dup = {"username": "viewer_user", "password": "Longer-Password-1", "role": "viewer"}
    assert client.post("/api/auth/users", json=dup, headers=admin).status_code == 409
    short = {"username": "newuser", "password": "short", "role": "viewer"}
    assert client.post("/api/auth/users", json=short, headers=admin).status_code == 422
    role = {"username": "newuser", "password": "Longer-Password-1", "role": "root"}
    assert client.post("/api/auth/users", json=role, headers=admin).status_code == 422


# ---- agents ----------------------------------------------------------------
def test_registration_requires_valid_enrollment_key(client):
    body = {"agent_id": "6f1c1a7e-0000-4000-8000-000000000001", "hostname": "h"}
    assert client.post("/api/agents/register", json=body).status_code == 401
    assert client.post("/api/agents/register", json=body, headers={"X-Enrollment-Key": "wrong"}).status_code == 401
    assert client.post("/api/agents/register", json=body, headers={"X-Enrollment-Key": "test-enrollment-key"}).status_code == 201
    assert client.post("/api/agents/register", json=body, headers={"X-Enrollment-Key": "test-enrollment-key"}).status_code == 409


def test_registration_rejects_invalid_agent_id(client, creds):
    r = client.post("/api/agents/register", json={"agent_id": "not-a-uuid", "hostname": "h"},
                    headers={"X-Enrollment-Key": creds["enrollment_key"]})
    assert r.status_code == 422


def test_heartbeat_updates_status(client, admin, new_agent):
    aid, ah = new_agent()
    body = {"queue_depth": 2, "monitored_dirs": 1, "protected_files": 10, "watcher_healthy": True}
    assert client.post("/api/agents/heartbeat", json=body, headers=ah).status_code == 200
    assert client.get(f"/api/agents/{aid}", headers=admin).json()["status"] == "ONLINE"
    body["watcher_healthy"] = False
    client.post("/api/agents/heartbeat", json=body, headers=ah)
    assert client.get(f"/api/agents/{aid}", headers=admin).json()["status"] == "MONITORING_STOPPED"


def test_invalid_agent_credentials_rejected(client):
    r = client.post("/api/agents/heartbeat", json={}, headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401


def test_user_token_cannot_act_as_agent(client, admin):
    assert client.post("/api/agents/heartbeat", json={}, headers=admin).status_code == 401


def test_revoke_and_rotate(client, admin, new_agent):
    aid, old = new_agent()
    assert client.post(f"/api/agents/{aid}/revoke", headers=admin).status_code == 200
    assert client.post("/api/agents/heartbeat", json={}, headers=old).status_code == 401
    r = client.post(f"/api/agents/{aid}/rotate", headers=admin)
    fresh = {"Authorization": f"Bearer {r.json()['token']}"}
    assert client.post("/api/agents/heartbeat", json={}, headers=fresh).status_code == 200
    assert client.post("/api/agents/heartbeat", json={}, headers=old).status_code == 401


# ---- ingestion -------------------------------------------------------------
def test_ingest_persists_alert_incident_and_file_state(client, admin, new_agent, event_factory):
    aid, ah = new_agent()
    r = ingest(client, ah, [event_factory(aid)])
    assert r.status_code == 202 and r.json() == {"accepted": 1, "duplicate": 0}
    alerts = client.get("/api/alerts", headers=admin).json()
    assert alerts["total"] == 1 and alerts["items"][0]["severity"] == "HIGH"
    assert client.get("/api/incidents", headers=admin).json()["total"] == 1
    files = client.get("/api/files?state=modified", headers=admin).json()
    assert files["total"] == 1 and files["items"][0]["rel_path"] == "doc_00.txt"


def test_duplicate_submission_is_idempotent(client, admin, new_agent, event_factory):
    aid, ah = new_agent()
    ev = event_factory(aid)
    ingest(client, ah, [ev])
    r = ingest(client, ah, [ev])
    assert r.json() == {"accepted": 0, "duplicate": 1}
    assert client.get("/api/alerts", headers=admin).json()["total"] == 1


def test_events_of_one_incident_are_grouped(client, admin, new_agent, event_factory):
    aid, ah = new_agent()
    t = time.time()
    ingest(client, ah, [event_factory(aid, 1, ts=t - 2, path="a.txt"), event_factory(aid, 2, ts=t - 1, path="b.txt")])
    assert client.get("/api/incidents", headers=admin).json()["total"] == 1
    detail = client.get("/api/incidents/inc-1", headers=admin).json()
    assert len(detail["alerts"]) == 2 and len(detail["timeline"]) == 2
    assert detail["latest_explanation"] == {"summary": "test explanation"}


def test_event_for_another_agent_is_forbidden(client, new_agent, event_factory):
    aid, ah = new_agent()
    other, _ = new_agent()
    assert ingest(client, ah, [event_factory(other)]).status_code == 403


def test_ingest_requires_agent_credentials(client, admin, new_agent, event_factory):
    aid, _ = new_agent()
    assert client.post("/api/events/ingest", json={"events": [event_factory(aid)]}).status_code == 401
    assert ingest(client, admin, [event_factory(aid)]).status_code == 401


@pytest.mark.parametrize("path", ["../etc/passwd", "/etc/passwd", "C:/Windows/x", "a/../../b", "a\u0000b"])
def test_malicious_paths_rejected(client, new_agent, event_factory, path):
    aid, ah = new_agent()
    assert ingest(client, ah, [event_factory(aid, path=path)]).status_code == 422


def test_invalid_hash_rejected(client, new_agent, event_factory):
    aid, ah = new_agent()
    ev = event_factory(aid)
    ev["evidence"][0]["new_hash"] = "xyz"
    assert ingest(client, ah, [ev]).status_code == 422


def test_invalid_severity_and_future_timestamp_rejected(client, new_agent, event_factory):
    aid, ah = new_agent()
    bad_sev = event_factory(aid)
    bad_sev["severity"] = "EXTREME"
    assert ingest(client, ah, [bad_sev]).status_code == 422
    future = event_factory(aid, 2, ts=time.time() + 100000)
    assert ingest(client, ah, [future]).status_code == 422


def test_batch_size_and_payload_size_limits(client, new_agent, event_factory):
    aid, ah = new_agent()
    many = [event_factory(aid, n) for n in range(101)]
    assert ingest(client, ah, many).status_code == 422
    big = client.post("/api/events/ingest", content=b"x" * 2_100_000,
                      headers={**ah, "Content-Type": "application/json"})
    assert big.status_code == 413


# ---- queries ---------------------------------------------------------------
def test_filters_sorting_and_pagination_validation(client, admin, new_agent, event_factory):
    aid, ah = new_agent()
    ingest(client, ah, [event_factory(aid)])
    assert client.get("/api/alerts?severity=critical", headers=admin).json()["total"] == 0
    assert client.get("/api/alerts?severity=high", headers=admin).json()["total"] == 1
    assert client.get("/api/alerts?sort=-risk_score", headers=admin).status_code == 200
    assert client.get("/api/alerts?sort=bogus", headers=admin).status_code == 422
    assert client.get("/api/alerts?size=500", headers=admin).status_code == 422
    assert client.get("/api/alerts?page=0", headers=admin).status_code == 422


def test_missing_resources_return_404(client, admin):
    for path in ("/api/alerts/none", "/api/incidents/none", "/api/events/none", "/api/files/999", "/api/jobs/999",
                 "/api/agents/none"):
        assert client.get(path, headers=admin).status_code == 404, path


def test_incident_workflow(client, admin, user_headers, new_agent, event_factory):
    viewer, analyst = user_headers("viewer"), user_headers("analyst")
    aid, ah = new_agent()
    ingest(client, ah, [event_factory(aid)])
    body = {"status": "RESOLVED", "resolution": "authorised admin edit"}
    assert client.patch("/api/incidents/inc-1/status", json=body, headers=viewer).status_code == 403
    r = client.patch("/api/incidents/inc-1/status", json=body, headers=analyst)
    assert r.status_code == 200 and r.json()["status"] == "RESOLVED"
    assert client.patch("/api/incidents/inc-1/status", json={"status": "DONE"}, headers=analyst).status_code == 422
    n = client.post("/api/incidents/inc-1/notes", json={"text": "checked with owner"}, headers=analyst)
    assert n.status_code == 201 and len(n.json()["notes"]) == 1
    assert client.patch("/api/incidents/missing/status", json=body, headers=analyst).status_code == 404


def test_metrics_reflect_stored_data_only(client, admin, new_agent, event_factory):
    empty = client.get("/api/metrics/summary", headers=admin).json()
    assert empty["agents_total"] == 0 and empty["active_incidents"] == 0 and empty["high_critical_alerts"] == 0
    aid, ah = new_agent()
    client.post("/api/agents/heartbeat", json={"monitored_dirs": 2, "protected_files": 40}, headers=ah)
    ingest(client, ah, [event_factory(aid)])
    s = client.get("/api/metrics/summary", headers=admin).json()
    assert s["agents_total"] == 1 and s["agents_online"] == 1
    assert s["protected_directories"] == 2 and s["protected_files"] == 40
    assert s["active_incidents"] == 1 and s["high_critical_alerts"] == 1
    assert client.get("/api/metrics/file-activity", headers=admin).json()
    assert client.get("/api/metrics/threat-distribution", headers=admin).json()["severity"] == {"HIGH": 1}
    assert client.get("/api/metrics/agent-health", headers=admin).json()[0]["status"] == "ONLINE"
    assert client.get("/api/metrics/integrity-history", headers=admin).status_code == 200


# ---- policies and jobs -----------------------------------------------------
def test_policy_create_update_and_permissions(client, admin, user_headers):
    viewer = user_headers("viewer")
    assert client.post("/api/policies", json={"name": "p", "body": POLICY}, headers=viewer).status_code == 403
    r = client.post("/api/policies", json={"name": "default", "body": POLICY}, headers=admin)
    assert r.status_code == 201 and r.json()["version"] == 1
    assert client.post("/api/policies", json={"name": "default", "body": POLICY}, headers=admin).status_code == 409
    u = client.put(f"/api/policies/{r.json()['id']}", json={"name": "default", "body": POLICY}, headers=admin)
    assert u.status_code == 200 and u.json()["version"] == 2
    assert len(client.get("/api/policies", headers=viewer).json()) == 1


@pytest.mark.parametrize("mutate", [
    lambda p: p["risk"]["severity"].update(medium=90),
    lambda p: p["detection"].update(mass_rename_files=0),
    lambda p: p["detection"].update(window_seconds="30"),
    lambda p: p["risk"]["weights"].update(mass_rename=101),
    lambda p: p.update(roots=[]),
    lambda p: p["roots"][0].update(path="/data/../etc"),
    lambda p: p["roots"][0].update(path="/"),
    lambda p: p.pop("detection"),
])
def test_invalid_policy_rejected_and_not_stored(client, admin, mutate):
    bad = copy.deepcopy(POLICY)
    mutate(bad)
    assert client.post("/api/policies", json={"name": "bad", "body": bad}, headers=admin).status_code == 422
    assert client.get("/api/policies", headers=admin).json() == []


def test_jobs_are_recorded_admin_only_and_approval_needs_reason(client, admin, user_headers):
    analyst = user_headers("analyst")
    body = {"paths": [], "reason": "scheduled verification"}
    assert client.post("/api/files/scan", json=body, headers=analyst).status_code == 403
    r = client.post("/api/files/scan", json=body, headers=admin)
    assert r.status_code == 202 and "job_id" in r.json()
    assert client.post("/api/files/baseline/approve", json={"reason": "  "}, headers=admin).status_code == 422
    assert client.post("/api/files/baseline/approve", json=body, headers=admin).status_code == 202
    assert client.get("/api/jobs", headers=admin).json()["total"] == 2


# ---- storage security and audit chain --------------------------------------
def verify_chain(db):
    prev = "0" * 64
    for r in db.query(AuditLog).order_by(AuditLog.id):
        payload = json.dumps([prev, r.id, r.actor, r.action, r.target, r.prev_state, r.new_state],
                             sort_keys=True, default=str)
        if r.prev_hash != prev or r.hash != hashlib.sha256(payload.encode()).hexdigest():
            return r.id
        prev = r.hash
    return None


def test_passwords_and_tokens_are_stored_hashed(client, creds, user_headers):
    user_headers("viewer")
    r = client.post("/api/auth/login", json={"username": creds["user"], "password": creds["password"]})
    token = r.json()["access_token"]
    with SessionLocal() as db:
        user = db.query(User).filter_by(username=creds["user"]).one()
        assert user.password_hash.startswith("$argon2id$") and creds["password"] not in user.password_hash
        hashes = {s.token_hash for s in db.query(UserSession)}
        assert hashlib.sha256(token.encode()).hexdigest() in hashes and token not in hashes


def test_audit_log_is_chained_tamper_evident_and_secret_free(client, creds, admin, user_headers, new_agent):
    user_headers("analyst")
    client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    aid, _ = new_agent()
    client.post(f"/api/agents/{aid}/revoke", headers=admin)
    with SessionLocal() as db:
        assert db.query(AuditLog).count() >= 5 and verify_chain(db) is None
        dump = json.dumps([[r.actor, r.action, r.target, r.prev_state, r.new_state] for r in db.query(AuditLog)])
        assert creds["password"] not in dump and "Longer-Password-1" not in dump and creds["enrollment_key"] not in dump
        actions = {r.action for r in db.query(AuditLog)}
        assert {"bootstrap_admin", "login_failure", "user_create", "agent_register", "agent_revoke"} <= actions
        db.query(AuditLog).filter_by(id=2).update({"action": "forged"})
        db.commit()
        assert verify_chain(db) == 2
