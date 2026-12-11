#!/usr/bin/env python3
"""Integrity and overhead benchmarks in a temporary directory. Results depend on this machine."""
from __future__ import annotations
import argparse
import csv
import json
import os
import platform
import random
import sys
import tempfile
import time
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))
from fileguard import __version__  # noqa: E402
from fileguard.detection.entropy import file_entropy  # noqa: E402
from fileguard.detection.integrity import compare  # noqa: E402
from fileguard.detection.ransomware import Op, RansomwareDetector  # noqa: E402
from fileguard.hashing import hash_file  # noqa: E402


def snap_dir(root: Path) -> dict:
    out = {}
    for p in root.rglob("*"):
        if p.is_file():
            s = hash_file(p, root=root)
            out[p.relative_to(root).as_posix()] = {"sha256": s.sha256, "size": s.size, "mtime_ns": s.mtime_ns,
                                                    "inode": s.inode, "device": s.device, "mode": s.mode}
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--files", type=int, default=2000)
    ap.add_argument("--file-kb", type=int, default=64)
    ap.add_argument("--large-mb", type=int, default=256)
    ap.add_argument("--mismatches", type=int, default=50)
    ap.add_argument("--events", type=int, default=50000)
    ap.add_argument("--out", default="data/reports")
    a = ap.parse_args()
    proc, rng, res = psutil.Process(), random.Random(1), {}
    with tempfile.TemporaryDirectory(prefix="fg_bench_") as td:
        root = Path(td)
        for i in range(a.files):
            d = root / f"d{i % 20}"
            d.mkdir(exist_ok=True)
            (d / f"f{i}.bin").write_bytes(rng.randbytes(a.file_kb * 1024))
        proc.cpu_percent(None)
        time.sleep(2)
        res["idle_cpu_percent"] = proc.cpu_percent(None)
        t = time.perf_counter(); base = snap_dir(root); dt = time.perf_counter() - t
        mb = a.files * a.file_kb / 1024
        res.update(files_scanned=len(base), baseline_seconds=round(dt, 3), sha256_throughput_mb_s=round(mb / dt, 1))
        t = time.perf_counter(); cur = snap_dir(root); res["full_verification_seconds"] = round(time.perf_counter() - t, 3)
        victims = rng.sample(sorted(base), min(a.mismatches, len(base)))
        for v in victims:
            with open(root / v, "ab") as f:
                f.write(b"x")
        cur = snap_dir(root)
        found = {c.rel for c in compare(base, cur) if c.state == "MODIFIED"}
        res["mismatch_detection_rate"] = len(found & set(victims)) / len(victims)
        new = root / "d0" / "late.bin"; new.write_bytes(b"late")
        res["missed_event_reconciliation_detects_new_file"] = any(c.state == "CREATED" for c in compare(base, snap_dir(root)))
        big = root / "large.bin"
        with open(big, "wb") as f:
            for _ in range(a.large_mb):
                f.write(os.urandom(1024 * 1024))
        t = time.perf_counter(); hash_file(big); dt = time.perf_counter() - t
        res.update(large_file_mb=a.large_mb, large_file_seconds=round(dt, 3), large_file_mb_s=round(a.large_mb / dt, 1))
        t = time.perf_counter(); file_entropy(big, 1 << 20); res["entropy_1MiB_sample_seconds"] = round(time.perf_counter() - t, 4)
        det = RansomwareDetector(30, 10, 2, 8, 5, {"txt"})
        proc.cpu_percent(None); t0 = time.perf_counter()
        for i in range(a.events):
            det.add(Op(i * 0.001, "modified", f"d{i % 20}/f{i % 500}", f"d{i % 20}"))
        dt = time.perf_counter() - t0
        res.update(active_cpu_percent=proc.cpu_percent(None), detector_events_per_second=round(a.events / dt),
                   memory_rss_mb=round(proc.memory_info().rss / 1e6, 1))
    meta = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "software_version": __version__,
            "os": platform.platform(), "python": platform.python_version(), "config": vars(a),
            "not_measured": ["backend transmission delay", "dashboard refresh latency", "watcher end-to-end event rate"]}
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps({"meta": meta, "results": res}, indent=2))
    with open(out / "benchmark.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["metric", "value"]); w.writerows(res.items())
    rows = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in res.items())
    (out / "benchmark.html").write_text(f"<html><body><h1>FileGuard benchmark</h1><pre>{json.dumps(meta, indent=2)}</pre>"
                                        f"<table border=1>{rows}</table></body></html>")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
