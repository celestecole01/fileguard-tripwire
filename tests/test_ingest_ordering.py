"""Out-of-order delivery must not weaken incident severity or overwrite newer file state."""
from __future__ import annotations
import time


def _ingest(client, headers, events):
    return client.post("/api/events/ingest", json={"events": events}, headers=headers)


def test_older_event_arriving_late_does_not_lower_severity(client, admin, new_agent, event_factory):
    aid, ah = new_agent()
    t = time.time()
    newer = event_factory(aid, 2, severity="CRITICAL", score=100, ts=t - 1, path="b.txt")
    older = event_factory(aid, 1, severity="MEDIUM", score=50, ts=t - 10, path="a.txt")
    assert _ingest(client, ah, [newer]).status_code == 202
    assert _ingest(client, ah, [older]).status_code == 202
    inc = client.get("/api/incidents/inc-1", headers=admin).json()
    assert inc["severity"] == "CRITICAL" and inc["risk_score"] == 100


def test_later_higher_event_still_raises_severity(client, admin, new_agent, event_factory):
    aid, ah = new_agent()
    t = time.time()
    _ingest(client, ah, [event_factory(aid, 1, severity="MEDIUM", score=50, ts=t - 10, path="a.txt")])
    _ingest(client, ah, [event_factory(aid, 2, severity="CRITICAL", score=100, ts=t - 1, path="b.txt")])
    inc = client.get("/api/incidents/inc-1", headers=admin).json()
    assert inc["severity"] == "CRITICAL" and inc["risk_score"] == 100


def test_incident_start_uses_earliest_event(client, admin, new_agent, event_factory):
    aid, ah = new_agent()
    t = time.time()
    _ingest(client, ah, [event_factory(aid, 2, ts=t - 1, path="b.txt")])
    _ingest(client, ah, [event_factory(aid, 1, ts=t - 10, path="a.txt")])
    inc = client.get("/api/incidents/inc-1", headers=admin).json()
    assert abs(inc["start_ts"] - (t - 15)) < 1


def test_older_file_event_does_not_overwrite_newer_file_state(client, admin, new_agent, event_factory):
    aid, ah = new_agent()
    t = time.time()
    deleted = event_factory(aid, 2, ts=t - 1, path="same.txt", event="deleted")
    modified = event_factory(aid, 1, ts=t - 10, path="same.txt", event="modified")
    _ingest(client, ah, [deleted])
    _ingest(client, ah, [modified])
    assert client.get("/api/files?state=deleted", headers=admin).json()["total"] == 1
    assert client.get("/api/files?state=modified", headers=admin).json()["total"] == 0
