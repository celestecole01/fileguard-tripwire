"""Watchdog wrapper with debounce, overflow detection and restart."""
from __future__ import annotations
import logging
import threading
import time
from typing import Callable

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

log = logging.getLogger("fileguard.watcher")
Callback = Callable[[str, str, str | None, float], None]


class _Handler(FileSystemEventHandler):
    def __init__(self, w: "Watcher") -> None:
        self.w = w

    def on_any_event(self, event) -> None:  # type: ignore[override]
        if event.is_directory:
            return
        t = event.event_type
        if t == "moved":
            self.w.push("renamed", event.src_path, event.dest_path)
        elif t in ("created", "modified", "deleted"):
            self.w.push(t, event.src_path, None)


class Watcher:
    def __init__(self, path: str, recursive: bool, callback: Callback, debounce: float = 1.0, max_pending: int = 100000) -> None:
        self.path, self.recursive, self.cb, self.debounce, self.max_pending = path, recursive, callback, debounce, max_pending
        self.pending: dict[str, tuple[str, float]] = {}
        self.lock = threading.Lock()
        self.overflow = False
        self.observer: Observer | None = None
        self._stop = threading.Event()
        self.last_event: float | None = None

    def push(self, kind: str, src: str, dest: str | None) -> None:
        now = time.time()
        self.last_event = now
        if kind in ("renamed", "deleted"):
            self._deliver(kind, src, dest, now)
            return
        with self.lock:
            if len(self.pending) >= self.max_pending and src not in self.pending:
                self.overflow = True
                return
            prev = self.pending.get(src)
            self.pending[src] = ("modified" if prev or kind == "modified" else "created", now)

    def _deliver(self, kind: str, src: str, dest: str | None, ts: float) -> None:
        try:
            self.cb(kind, src, dest, ts)
        except Exception:
            log.exception("callback failed for %s %s", kind, src)

    def _flush_loop(self) -> None:
        while not self._stop.is_set():
            time.sleep(self.debounce / 2)
            now = time.time()
            with self.lock:
                ready = [(p, k, t) for p, (k, t) in self.pending.items() if now - t >= self.debounce]
                for p, _, _ in ready:
                    del self.pending[p]
            for p, k, t in ready:
                self._deliver(k, p, None, t)

    def start(self) -> None:
        self._stop.clear()
        self.observer = Observer()
        self.observer.schedule(_Handler(self), self.path, recursive=self.recursive)
        self.observer.start()
        threading.Thread(target=self._flush_loop, daemon=True).start()

    def healthy(self) -> bool:
        return bool(self.observer and self.observer.is_alive()) and not self.overflow

    def ensure_running(self) -> bool:
        """Restart a dead observer. Returns True if a reconcile scan is needed."""
        need = self.overflow
        if not (self.observer and self.observer.is_alive()):
            log.error("watcher died; restarting")
            try:
                self.observer = Observer()
                self.observer.schedule(_Handler(self), self.path, recursive=self.recursive)
                self.observer.start()
            except Exception:
                log.exception("restart failed")
            need = True
        self.overflow = False
        return need

    def stop(self) -> None:
        self._stop.set()
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=5)
