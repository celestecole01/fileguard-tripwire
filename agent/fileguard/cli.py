"""fileguard CLI: init | scan | watch | status | baseline | canary | incidents | report | register."""
from __future__ import annotations
import argparse
import json
import logging
import os
import platform
import signal
import sys
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

from . import __version__, canary as cnry, manifest, scanner
from .config import load_settings
from .detection.integrity import compare
from .event_processor import EventProcessor
from .event_queue import EventQueue
from .policy import Policy, PolicyError, Root, load_policy
from .reporting import build, write
from .state_store import StateStore
from .transport import Transport
from .watcher import Watcher

DEFAULT_POLICY = os.environ.get("FILEGUARD_POLICY", "config/policy.example.yaml")


def _ctx(args):
    s = load_settings()
    h = RotatingFileHandler(s.home / "agent.log", maxBytes=2_000_000, backupCount=3)
    logging.basicConfig(level=logging.INFO, handlers=[h, logging.StreamHandler()],
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        pol = load_policy(args.policy)
    except PolicyError as e:
        sys.exit(f"INVALID POLICY (refusing to start with a weaker policy): {e}")
    roots = [Root(Path(args.path).resolve(), True, "standard", True)] if getattr(args, "path", None) else pol.roots
    store = StateStore(s.db_path)
    queue = EventQueue(s.db_path.with_name("queue.db"), pol.raw["queue"]["max_events"])
    return s, pol, roots, store, queue


def _load_baseline(s, root: Root, store: StateStore) -> tuple[dict, int]:
    d = scanner.baseline_dir(s.baseline_dir, root.path)
    latest = scanner.latest_baseline(d)
    if latest is None:
        sys.exit(f"no baseline for {root.path}; run: fileguard init --path {root.path}")
    key = manifest.load_or_create_key(s.key_file)
    try:
        body = manifest.load_manifest(latest, key)
    except manifest.ManifestError as e:
        store.audit("agent", "baseline_auth_failure", str(root.path), str(e))
        sys.exit(f"BASELINE AUTHENTICATION FAILED: {e}")
    return body["files"], body["baseline_version"]


def _write_baseline(s, pol: Policy, root: Root, store: StateStore, files: dict, version: int) -> Path:
    key = manifest.load_or_create_key(s.key_file)
    doc = manifest.build_manifest(store.agent_id(), str(root.path), version, files, key, pol.version)
    return manifest.save_manifest(doc, scanner.baseline_dir(s.baseline_dir, root.path))


def cmd_init(a):
    s, pol, roots, store, _ = _ctx(a)
    for r in roots:
        if not r.path.is_dir():
            sys.exit(f"not a directory: {r.path}")
        entries, errs = scanner.scan(r.path, pol, r.recursive)
        d = scanner.baseline_dir(s.baseline_dir, r.path)
        prev = scanner.latest_baseline(d)
        v = int(prev.stem.split("_v")[1]) + 1 if prev else 1
        out = _write_baseline(s, pol, r, store, entries, v)
        store.audit("admin", "baseline_create", str(r.path), {"version": v, "files": len(entries)})
        print(f"{r.path}: baseline v{v} with {len(entries)} files, {len(errs)} skipped/failed -> {out}")
        if r.canary and pol.raw["canary"]["enabled"]:
            print("  tip: run 'fileguard canary create' to add tripwires, then re-run init to include them")


def cmd_scan(a):
    s, pol, roots, store, _ = _ctx(a)
    code = 0
    for r in roots:
        base, v = _load_baseline(s, r, store)
        cur, errs = scanner.scan(r.path, pol, r.recursive)
        changes = compare(base, cur, errs)
        print(f"{r.path} (baseline v{v}): {len(cur)} files, {len(changes)} change(s)")
        for c in changes:
            print(f"  {c.state:<20} {c.rel}" + (f" -> {c.new_rel}" if c.new_rel else ""))
        code |= 1 if changes else 0
    store.meta_set("last_scan", str(time.time()))
    sys.exit(code)


def cmd_baseline(a):
    s, pol, roots, store, _ = _ctx(a)
    for r in roots:
        d = scanner.baseline_dir(s.baseline_dir, r.path)
        if a.action == "list":
            for p in sorted(d.glob("baseline_v*.json")):
                print(p)
        elif a.action == "verify":
            _load_baseline(s, r, store)
            print(f"{r.path}: manifest authentic")
        elif a.action == "approve":
            if not a.reason:
                sys.exit("--reason is required")
            base, v = _load_baseline(s, r, store)
            cur, errs = scanner.scan(r.path, pol, r.recursive)
            changes = [c for c in compare(base, cur, errs) if c.state != "VERIFICATION_FAILED"]
            sel = set(a.files or [c.rel for c in changes])
            new = dict(base)
            for c in changes:
                if c.rel not in sel and (c.new_rel or "") not in sel:
                    continue
                new.pop(c.rel, None)
                if c.new is not None:
                    new[c.new_rel or c.rel] = c.new
            _write_baseline(s, pol, r, store, new, v + 1)
            store.audit(a.admin, "baseline_approve", str(r.path),
                        {"from": v, "to": v + 1, "reason": a.reason, "files": sorted(sel)})
            print(f"approved {len(sel)} change(s) -> baseline v{v + 1}")


def cmd_canary(a):
    s, pol, roots, store, _ = _ctx(a)
    for r in roots:
        if a.action == "create":
            for name in pol.raw["canary"]["names"]:
                try:
                    c = cnry.create_canary(r.path, name)
                    store.add_canary(c, str(r.path))
                    store.audit("admin", "canary_create", c.path, {"id": c.canary_id})
                    print(f"created {c.path}")
                except FileExistsError:
                    pass
        elif a.action == "verify":
            for c in store.canaries():
                st = cnry.check_canary(cnry.Canary(c["canary_id"], c["path"], c["sha256"], c["created"],
                                                   c["directory"], c["ctype"]))
                print(f"{c['path']}: {st}")
        elif a.action == "rotate":
            for c in store.canaries():
                if c["state"] != "TRUSTED":
                    print(f"NOT rotating triggered canary {c['path']} ({c['state']}); investigate first")
                    continue
                store.audit("admin", "canary_rotate", c["path"], {"old": c["canary_id"]})
                p = Path(c["path"])
                p.unlink(missing_ok=True)
                n = cnry.create_canary(p.parent, p.name)
                store.conn.execute("DELETE FROM canaries WHERE canary_id=?", (c["canary_id"],))
                store.add_canary(n, c["root"])
                print(f"rotated {n.path}")


def cmd_status(a):
    s, pol, roots, store, queue = _ctx(a)
    print(json.dumps({"agent_id": store.agent_id(), "hostname": platform.node(), "os": platform.platform(),
                      "version": __version__, "monitored_roots": [str(r.path) for r in roots],
                      "last_scan": store.meta_get("last_scan"), "last_reconcile": store.meta_get("last_reconcile"),
                      "queue": queue.health(), "canaries": len(store.canaries()),
                      "audit_chain_ok": store.verify_audit()[0]}, indent=2))


def cmd_incidents(a):
    *_, store, _q = _ctx(a)
    for i in store.incidents(a.limit):
        print(f"{i['incident_id'][:8]} {i['severity']:<8} score={i['risk_score']:<3} files={i['affected_file_count']:<4} "
              f"{', '.join(x['name'] for x in i['indicators'])}")
        if a.explain:
            print(json.dumps(i["explanation"], indent=2))


def cmd_report(a):
    s, pol, roots, store, queue = _ctx(a)
    out = write(build(store, queue), a.format, Path(a.out or f"data/reports/report.{a.format}"))
    print(out)


def cmd_register(a):
    import requests
    s, pol, roots, store, queue = _ctx(a)
    url = (a.url or s.backend_url).rstrip("/")
    key = os.environ.get("FILEGUARD_ENROLLMENT_KEY", "")
    if not url or not key:
        sys.exit("set --url (or FILEGUARD_BACKEND_URL) and FILEGUARD_ENROLLMENT_KEY")
    r = requests.post(f"{url}/api/agents/register", headers={"X-Enrollment-Key": key}, timeout=10,
                      json={"agent_id": store.agent_id(), "hostname": platform.node(),
                            "os": platform.platform(), "version": __version__})
    if r.status_code != 201:
        sys.exit(f"registration failed: HTTP {r.status_code}")
    fd = os.open(s.home / "agent_token", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(r.json()["token"])
    store.audit("admin", "agent_register", store.agent_id(), {"backend": url})
    print("registered; token stored in", s.home / "agent_token")


def cmd_watch(a):
    s, pol, roots, store, queue = _ctx(a)
    tr = Transport(s.backend_url, s.agent_token)
    procs, watchers = [], []
    store.audit("agent", "agent_start", store.agent_id(), {"version": __version__})
    for r in roots:
        base, _ = _load_baseline(s, r, store)
        p = EventProcessor(r, pol, base, store, queue)
        n = p.reconcile()
        if n:
            print(f"startup reconcile found {n} change(s) while agent was down")
        w = Watcher(str(r.path), r.recursive,
                    lambda k, src, dst, ts, p=p: p.handle(k, src, dst, ts), pol.raw["monitoring"]["debounce_seconds"])
        w.start()
        procs.append(p)
        watchers.append(w)
        print(f"watching {r.path} [{r.level}]")
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    last_rec, last_flush, last_hb = time.time(), 0.0, 0.0
    interval = pol.raw["monitoring"]["reconcile_interval_seconds"]
    while not stop.is_set():
        time.sleep(1)
        now = time.time()
        for p, w in zip(procs, watchers):
            if w.ensure_running() or now - last_rec >= interval:
                p.reconcile()
                if now - last_rec >= interval:
                    last_rec = now
        if now - last_flush >= 5:
            tr.flush(queue)
            queue.purge_sent(pol.raw["queue"]["retention_days"])
            last_flush = now
        if now - last_hb >= 30:
            tr.heartbeat({"hostname": platform.node(), "os": platform.platform(), "version": __version__,
                          "queue_depth": queue.health()["depth"], "monitored_dirs": len(roots),
                          "protected_files": sum(len(p.baseline) for p in procs),
                          "watcher_healthy": all(w.healthy() for w in watchers)})
            last_hb = now
    for w in watchers:
        w.stop()
    store.audit("agent", "agent_stop", store.agent_id())
    tr.flush(queue)
    print("stopped")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="fileguard")
    ap.add_argument("--policy", default=DEFAULT_POLICY)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, fn, **kw):
        p = sub.add_parser(name)
        p.add_argument("--path")
        p.set_defaults(fn=fn)
        return p
    add("init", cmd_init); add("scan", cmd_scan); add("watch", cmd_watch); add("status", cmd_status)
    b = add("baseline", cmd_baseline)
    b.add_argument("action", choices=["list", "verify", "approve"])
    b.add_argument("--reason"); b.add_argument("--admin", default="admin"); b.add_argument("--files", nargs="*")
    c = add("canary", cmd_canary)
    c.add_argument("action", choices=["create", "verify", "rotate"])
    i = add("incidents", cmd_incidents)
    i.add_argument("--limit", type=int, default=20); i.add_argument("--explain", action="store_true")
    r = add("report", cmd_report)
    r.add_argument("--format", choices=["json", "csv"], default="json"); r.add_argument("--out")
    rg = add("register", cmd_register)
    rg.add_argument("--url")
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
