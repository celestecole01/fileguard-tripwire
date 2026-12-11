"""Optional delivery to the backend. Failure never affects local detection."""
from __future__ import annotations
import logging
import time

import requests

from .event_queue import EventQueue

log = logging.getLogger("fileguard.transport")


class Transport:
    def __init__(self, url: str, token: str, verify: bool | str = True, timeout: int = 5) -> None:
        self.url, self.token, self.verify, self.timeout = url.rstrip("/"), token, verify, timeout
        self.last_ok: float | None = None

    @property
    def enabled(self) -> bool:
        return bool(self.url and self.token)

    def flush(self, q: EventQueue, batch: int = 50) -> int:
        if not self.enabled:
            return 0
        sent = 0
        while True:
            evs = q.pending(batch)
            if not evs:
                break
            ids = [e["event_id"] for e in evs]
            try:
                r = requests.post(f"{self.url}/api/events/ingest", json={"events": evs},
                                  headers={"Authorization": f"Bearer {self.token}"},
                                  timeout=self.timeout, verify=self.verify)
                if r.status_code // 100 == 2:
                    q.mark_sent(ids)
                    sent += len(ids)
                    self.last_ok = time.time()
                else:
                    log.warning("backend rejected batch: HTTP %s", r.status_code)
                    q.mark_failed(ids)
                    break
            except requests.RequestException as e:
                log.warning("backend unreachable: %s", type(e).__name__)
                q.mark_failed(ids)
                break
        return sent

    def heartbeat(self, payload: dict) -> bool:
        if not self.enabled:
            return False
        try:
            r = requests.post(f"{self.url}/api/agents/heartbeat", json=payload,
                              headers={"Authorization": f"Bearer {self.token}"},
                              timeout=self.timeout, verify=self.verify)
            ok = r.status_code // 100 == 2
            if ok:
                self.last_ok = time.time()
            return ok
        except requests.RequestException:
            return False
