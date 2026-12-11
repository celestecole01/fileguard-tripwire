"""Correlation, duplicate suppression, and the durable offline queue."""
from __future__ import annotations
import os

from fileguard.detection.correlation import Correlator
from fileguard.event_queue import EventQueue

T0 = 1_700_000_000.0


def ind(name):
    return {"name": name, "observed": 1, "threshold": 1, "detail": ""}


def ev(path):
    return {"path": path, "directory": ""}


def test_first_event_emits_and_related_events_join_same_incident():
    c = Correlator("a1", 30, 60)
    inc1, emit1 = c.update(T0, [ind("x")], ev("f1"))
    inc2, emit2 = c.update(T0 + 1, [ind("x")], ev("f2"))
    assert emit1 and not emit2 and inc1 is inc2
    assert inc2.files == {"f1", "f2"} and len(inc2.evidence) == 2


def test_new_indicator_emits_immediately():
    c = Correlator("a1", 30, 60)
    c.update(T0, [ind("x")], ev("f1"))
    _, emit = c.update(T0 + 1, [ind("y")], ev("f2"))
    assert emit


def test_growth_after_cooldown_emits_again():
    c = Correlator("a1", 30, 60)
    c.update(T0, [ind("x")], ev("f1"))
    c.update(T0 + 30, [ind("x")], ev("f2"))
    _, emit = c.update(T0 + 61, [ind("x")], ev("f3"))
    assert emit


def test_repeat_of_same_file_never_counts_as_growth():
    c = Correlator("a1", 30, 60)
    c.update(T0, [ind("x")], ev("f1"))
    _, emit = c.update(T0 + 120, [ind("x")], ev("f1"))
    assert not emit


def test_long_gap_starts_new_incident():
    c = Correlator("a1", 30, 60)
    a, _ = c.update(T0, [ind("x")], ev("f1"))
    b, emit = c.update(T0 + 61, [ind("x")], ev("f2"))
    assert a.incident_id != b.incident_id and emit


def test_evidence_is_bounded():
    c = Correlator("a1", 30, 60, max_evidence=3)
    for i in range(10):
        inc, _ = c.update(T0 + i * 0.1, [ind("x")], ev(f"f{i}"))
    assert len(inc.evidence) == 3 and len(inc.files) == 10


def test_queue_deduplicates_by_event_id(tmp_path):
    q = EventQueue(tmp_path / "q.db")
    assert q.enqueue({"event_id": "e1"}) is True
    assert q.enqueue({"event_id": "e1"}) is False
    assert q.health()["depth"] == 1


def test_queue_survives_restart_and_tracks_sent(tmp_path):
    db = tmp_path / "q.db"
    q1 = EventQueue(db)
    q1.enqueue({"event_id": "e1"})
    q1.enqueue({"event_id": "e2"})
    q1.conn.close()
    q2 = EventQueue(db)
    assert {e["event_id"] for e in q2.pending()} == {"e1", "e2"}
    q2.mark_sent(["e1"])
    assert {e["event_id"] for e in q2.pending()} == {"e2"}
    q2.mark_failed(["e2"])
    assert q2.health() == {"depth": 1, "total": 2, "max": 50000}


def test_queue_is_bounded(tmp_path):
    q = EventQueue(tmp_path / "q.db", max_events=3)
    for i in range(5):
        q.enqueue({"event_id": f"e{i}"})
    assert q.health()["total"] == 3


def test_processor_does_not_emit_duplicate_for_identical_event(make_files, make_processor, stores):
    files = make_files(3)
    proc = make_processor()
    files[0].write_text("edit")
    assert proc.handle("modified", str(files[0]), None, T0)
    assert proc.handle("modified", str(files[0]), None, T0 + 0.5) is None
    assert stores[1].health()["depth"] == 1
