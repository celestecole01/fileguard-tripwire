"""End-to-end workflow: real agent pipeline -> authenticated backend -> stored, queryable evidence.

The agent and backend run in the same process; only HTTP transport is simulated by FastAPI's TestClient.
"""
from __future__ import annotations
import os
import time
from pathlib import Path

import yaml

from fileguard import scanner
from fileguard.canary import create_canary
from fileguard.event_processor import EventProcessor
from fileguard.event_queue import EventQueue
from fileguard.manifest import build_manifest, load_manifest, load_or_create_key, save_manifest
from fileguard.policy import validate
from fileguard.state_store import StateStore

REPO = Path(__file__).resolve().parents[1]


def test_full_workflow(client, admin, creds, tmp_path):
    # 1-2. isolated directories and synthetic files
    root_dir, state_dir = tmp_path / "root", tmp_path / "state"
    root_dir.mkdir()
    state_dir.mkdir()
    raw = yaml.safe_load((REPO / "config" / "policy.example.yaml").read_text())
    raw["roots"] = [{"path": str(root_dir), "recursive": True, "level": "standard", "canary": True}]
    policy = validate(raw)
    root = policy.roots[0]
    files = []
    for i in range(20):
        p = root.path / f"doc_{i:02d}.txt"
        p.write_text(f"file {i}\n" + "lorem ipsum dolor sit amet\n" * 50)
        files.append(p)
    store, queue = StateStore(state_dir / "state.db"), EventQueue(state_dir / "queue.db")
    canary = create_canary(root.path, "Lab_Configuration.txt")
    store.add_canary(canary, str(root.path))

    # 3. trusted, authenticated baseline
    scanned, errors = scanner.scan(root.path, policy)
    assert not errors
    key = load_or_create_key(state_dir / "manifest.key")
    manifest = save_manifest(build_manifest(store.agent_id(), str(root.path), 1, scanned, key, policy.version),
                             state_dir / "baselines")
    baseline = load_manifest(manifest, key)["files"]
    assert set(baseline) == set(scanned)
    proc = EventProcessor(root, policy, baseline, store, queue)

    # 5-8. benign operation, unauthorized change, mass modification, canary trigger
    t = time.time() - 60
    fresh = root.path / "benign_new.txt"
    fresh.write_text("new benign file")
    assert proc.handle("created", str(fresh), None, t) is None
    files[0].write_text("tampered")
    first = proc.handle("modified", str(files[0]), None, t + 1)
    assert first["risk_score"] == 15 and first["severity"] == "LOW"
    for i, f in enumerate(files[1:11]):
        f.write_bytes(os.urandom(8192))
        proc.handle("modified", str(f), None, t + 2 + i * 0.1)
    Path(canary.path).write_text("tampered canary")
    last = proc.handle("modified", canary.path, None, t + 5)

    # 9. alert and explanation
    assert last["severity"] == "CRITICAL" and last["risk_score"] == 100
    assert isinstance(last["explanation"], dict) and last["explanation"]

    # 10. offline queue preserves events while the backend rejects the agent
    pending = sorted(queue.pending(100), key=lambda e: e["last_ts"])
    assert len(pending) >= 3
    denied = client.post("/api/events/ingest", json={"events": pending}, headers={"Authorization": "Bearer nope"})
    assert denied.status_code == 401 and queue.health()["depth"] == len(pending)

    # register, heartbeat, deliver
    aid = store.agent_id()
    reg = client.post("/api/agents/register", headers={"X-Enrollment-Key": creds["enrollment_key"]},
                      json={"agent_id": aid, "hostname": "lab-pc", "os": "test", "version": "1.0.0"})
    assert reg.status_code == 201
    ah = {"Authorization": f"Bearer {reg.json()['token']}"}
    hb = {"queue_depth": queue.health()["depth"], "monitored_dirs": 1, "protected_files": len(baseline),
          "watcher_healthy": True}
    assert client.post("/api/agents/heartbeat", json=hb, headers=ah).status_code == 200
    sent = client.post("/api/events/ingest", json={"events": pending}, headers=ah)
    assert sent.status_code == 202, sent.text
    assert sent.json() == {"accepted": len(pending), "duplicate": 0}
    queue.mark_sent([e["event_id"] for e in pending])
    assert queue.health()["depth"] == 0
    again = client.post("/api/events/ingest", json={"events": pending}, headers=ah)
    assert again.json() == {"accepted": 0, "duplicate": len(pending)}

    # 11-12. persistence and API retrieval
    incidents = client.get("/api/incidents", headers=admin).json()
    assert incidents["total"] == 1
    detail = client.get(f"/api/incidents/{incidents['items'][0]['id']}", headers=admin).json()
    assert detail["severity"] == "CRITICAL" and detail["risk_score"] == 100
    assert len(detail["alerts"]) == len(pending) and detail["latest_explanation"]
    paths = {e["path"] for e in detail["timeline"]}
    assert {"doc_00.txt", "Lab_Configuration.txt"} <= paths
    categories = {a["category"] for a in client.get("/api/alerts", headers=admin).json()["items"]}
    assert "canary_modification" in categories

    # 13. dashboard data
    states = client.get("/api/files/integrity/summary", headers=admin).json()
    assert states.get("MODIFIED", 0) >= 11
    canary_rows = client.get("/api/files?canary=true", headers=admin).json()
    assert canary_rows["total"] == 1 and canary_rows["items"][0]["rel_path"] == "Lab_Configuration.txt"
    summary = client.get("/api/metrics/summary", headers=admin).json()
    assert summary["agents_online"] == 1 and summary["protected_files"] == len(baseline)
    assert summary["active_incidents"] == 1 and summary["canary_alerts"] >= 1
    assert client.get("/api/metrics/agent-health", headers=admin).json()[0]["status"] == "ONLINE"

    # 16. investigator resolves the incident
    iid = incidents["items"][0]["id"]
    done = client.patch(f"/api/incidents/{iid}/status", headers=admin,
                        json={"status": "FALSE_POSITIVE", "resolution": "end-to-end test"})
    assert done.status_code == 200 and done.json()["status"] == "FALSE_POSITIVE"
