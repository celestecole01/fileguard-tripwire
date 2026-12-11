"""Watcher debounce, overflow handling, and live filesystem events.

The live tests use real OS notifications (inotify on Linux, ReadDirectoryChangesW on Windows) and
therefore depend on the host; they are timing-based and use generous timeouts.
"""
from __future__ import annotations
import os
import threading
import time

import pytest

from fileguard.watcher import Watcher


def wait_for(pred, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


def test_rapid_events_for_one_file_are_coalesced(root):
    w = Watcher(str(root.path), True, lambda *a: None, debounce=0.2)
    p = str(root.path / "a.txt")
    w.push("created", p, None)
    w.push("modified", p, None)
    assert len(w.pending) == 1 and w.pending[p][0] == "modified"


def test_delete_and_rename_are_delivered_immediately(root):
    got = []
    w = Watcher(str(root.path), True, lambda k, s, d, t: got.append((k, s, d)), debounce=5)
    w.push("deleted", "a", None)
    w.push("renamed", "b", "c")
    assert got == [("deleted", "a", None), ("renamed", "b", "c")]


def test_callback_exception_does_not_break_watcher(root):
    def boom(*a):
        raise RuntimeError("callback failure")
    Watcher(str(root.path), True, boom).push("deleted", "a", None)


def test_overflow_marks_unhealthy_and_requests_reconcile(root):
    w = Watcher(str(root.path), True, lambda *a: None, max_pending=2)
    for i in range(3):
        w.push("created", f"f{i}", None)
    assert w.overflow and not w.healthy()
    try:
        assert w.ensure_running() is True
        assert w.overflow is False
    finally:
        w.stop()


@pytest.fixture
def live(root):
    events, lock = [], threading.Lock()

    def cb(kind, src, dest, ts):
        with lock:
            events.append((kind, src, dest))
    w = Watcher(str(root.path), True, cb, debounce=0.2)
    w.start()
    time.sleep(0.5)
    yield root.path, lambda: list(events)
    w.stop()


def test_live_create_is_reported(live):
    path, snap = live
    (path / "new.txt").write_text("hello")
    assert wait_for(lambda: any(k in ("created", "modified") and s.endswith("new.txt") for k, s, _ in snap()))


def test_live_delete_is_reported(live):
    path, snap = live
    f = path / "gone.txt"
    f.write_text("x")
    time.sleep(0.6)
    os.remove(f)
    assert wait_for(lambda: any(k == "deleted" and s.endswith("gone.txt") for k, s, _ in snap()))


def test_live_rename_is_reported(live):
    path, snap = live
    f = path / "before.txt"
    f.write_text("x")
    time.sleep(0.6)
    os.rename(f, path / "after.txt")
    assert wait_for(lambda: any(k == "renamed" and d and d.endswith("after.txt") for k, _, d in snap()))
