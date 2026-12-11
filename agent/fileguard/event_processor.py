"""Turns raw filesystem events into explainable incident events."""
from __future__ import annotations
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

from . import scanner
from .detection.correlation import Correlator
from .detection.entropy import file_entropy, suspicious_increase
from .detection.explainer import explain
from .detection.ransomware import Op, RansomwareDetector
from .detection.risk import RiskEngine
from .event_queue import EventQueue
from .hashing import HashError
from .policy import Policy, Root
from .state_store import StateStore
from . import __version__

log = logging.getLogger("fileguard.processor")
MAP = {"suspicious_extension": "extension_change"}


class EventProcessor:
    def __init__(self, root: Root, policy: Policy, baseline: dict[str, dict], store: StateStore, queue: EventQueue) -> None:
        self.root, self.policy, self.baseline = root, policy, baseline
        self.store, self.queue = store, queue
        d, r = policy.raw["detection"], policy.raw["risk"]
        self.cfg = d
        self.detector = RansomwareDetector(d["window_seconds"], d["mass_modify_files"], d["mass_modify_dirs"],
                                           d["mass_rename_files"], d["mass_delete_files"], set(d["known_extensions"]))
        self.risk = RiskEngine(r["weights"], r["severity"], r["max_score"])
        self.agent_id = store.agent_id()
        self.corr = Correlator(self.agent_id, d["window_seconds"], d["alert_cooldown_seconds"])
        self.last_seen: dict[str, str] = {}
        self.canary_paths = {Path(c["path"]).resolve(): c for c in store.canaries() if c["enabled"]}
        self._lock = threading.RLock()

    def _rel(self, p: str) -> str | None:
        try:
            return Path(os.path.realpath(p)).relative_to(self.root.path).as_posix()
        except ValueError:
            return None

    def handle(self, kind: str, src: str, dest: str | None = None, ts: float | None = None) -> dict[str, Any] | None:
        with self._lock:
            return self._handle(kind, src, dest, ts)

    def _handle(self, kind: str, src: str, dest: str | None = None, ts: float | None = None) -> dict[str, Any] | None:
        ts = ts or time.time()
        rel = self._rel(src) if kind != "deleted" else self._rel_deleted(src)
        if rel is None or scanner.excluded(rel, self.policy.raw.get("exclusions", [])):
            return None
        full = self.root.path / rel
        names: set[str] = set()
        extra: list[dict[str, Any]] = []
        ev: dict[str, Any] = {"path": rel, "directory": os.path.dirname(rel), "event": kind, "ts": ts,
                              "old_hash": (self.baseline.get(rel) or {}).get("sha256"), "new_hash": None,
                              "old_entropy": (self.baseline.get(rel) or {}).get("entropy"), "new_entropy": None}
        op = Op(ts, kind, rel, ev["directory"])
        canary = self.canary_paths.get(full.resolve()) or self.canary_paths.get(full)
        if kind == "modified":
            try:
                snap = scanner.snapshot_file(full, self.root.path, self.policy)
            except (HashError, OSError) as e:
                ev["event"], ev["error"] = "verification_failed", str(e)
                snap = None
            if snap:
                ev["new_hash"] = snap["sha256"]
                base = self.baseline.get(rel)
                if self.last_seen.get(rel) == snap["sha256"] or (base and base["sha256"] == snap["sha256"]):
                    return None
                self.last_seen[rel] = snap["sha256"]
                ent = file_entropy(full, self.cfg["entropy_sample_bytes"])
                ev["new_entropy"] = ent.entropy
                if base:
                    names.add("unauthorized_modification")
                    op.entropy_jump = suspicious_increase(base.get("entropy", 0.0), ent.entropy,
                                                          self.cfg["entropy_threshold"], self.cfg["entropy_delta"])
        elif kind == "renamed" and dest:
            nrel = self._rel(dest)
            if nrel is None:
                return None
            ev["new_path"] = nrel
            op.old_ext = Path(rel).suffix.lstrip(".")
            op.new_ext = Path(nrel).suffix.lstrip(".")
        elif kind not in ("deleted", "created"):
            return None
        if kind in ("deleted", "renamed") and rel in self.baseline:
            names.add("unauthorized_modification")
        if self.root.level == "critical" and kind in ("modified", "deleted", "renamed") and rel in self.baseline:
            names.add("critical_file_modification")
        if canary is not None:
            ev["canary_id"] = canary["canary_id"]
            names.add("canary_deletion" if kind == "deleted" else "canary_modification")
            self.store.set_canary(canary["canary_id"], state="DELETED" if kind == "deleted" else "MODIFIED")
        for ind in self.detector.add(op):
            extra.append({"name": ind.name, "observed": ind.observed, "threshold": ind.threshold, "detail": ind.detail})
            names.add(ind.name)
        if not names:
            return None
        inds = extra + [{"name": n, "observed": 1, "threshold": 1, "detail": f"{kind} {rel}"}
                        for n in names if n not in {e["name"] for e in extra}]
        inc, emit = self.corr.update(ts, inds, ev)
        if not emit:
            return None
        return self._emit(inc)

    def _rel_deleted(self, src: str) -> str | None:
        try:
            return Path(os.path.abspath(src)).relative_to(self.root.path).as_posix()
        except ValueError:
            return None

    def _emit(self, inc: Any) -> dict[str, Any]:
        risk = self.risk.score({MAP.get(n, n) for n in inc.indicators})
        thr = {n: i["threshold"] for n, i in inc.indicators.items()}
        sev = risk.severity
        ovr = self.policy.raw["canary"].get("severity_override")
        if ovr and any(n.startswith("canary") for n in inc.indicators):
            sev = str(ovr).upper()
        out = {"event_id": f"{inc.incident_id}:{inc.revision}", "type": "incident", "agent_id": self.agent_id,
               "agent_version": __version__, "incident_id": inc.incident_id, "timestamp": time.time(),
               "first_ts": inc.first_ts, "last_ts": inc.last_ts, "severity": sev, "risk_score": risk.score,
               "breakdown": risk.breakdown, "indicators": list(inc.indicators.values()),
               "affected_file_count": len(inc.files), "directories": sorted(inc.directories),
               "evidence": inc.evidence, "policy_version": self.policy.version,
               "explanation": explain(inc, risk, thr, self.policy.version)}
        self.store.save_incident(out)
        self.queue.enqueue(out)
        return out

    def reconcile(self) -> int:
        """Re-scan and feed differences through the pipeline (covers missed events)."""
        from .detection.integrity import compare
        self.canary_paths = {Path(c["path"]).resolve(): c for c in self.store.canaries() if c["enabled"]}
        cur, errs = scanner.scan(self.root.path, self.policy, self.root.recursive)
        n = 0
        for c in compare(self.baseline, cur, errs):
            kind = {"MODIFIED": "modified", "REPLACED": "modified", "DELETED": "deleted",
                    "RENAMED": "renamed", "CREATED": "created"}.get(c.state)
            if kind:
                src = str(self.root.path / c.rel)
                dst = str(self.root.path / c.new_rel) if c.new_rel else None
                n += 1 if self.handle(kind, src, dst) else 0
        self.store.meta_set("last_reconcile", str(time.time()))
        return n
