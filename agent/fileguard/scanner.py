"""Directory enumeration and snapshotting. Symlinks are never followed."""
from __future__ import annotations
import hashlib
import logging
import os
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from .hashing import HashError, hash_file
from .manifest import ManifestError
from .policy import Policy

log = logging.getLogger("fileguard.scanner")


def excluded(rel: str, patterns: list[str]) -> bool:
    base = os.path.basename(rel)
    return any(fnmatch(rel, p) or fnmatch(base, p) for p in patterns)


def root_slug(root: Path) -> str:
    return hashlib.sha256(str(root).encode()).hexdigest()[:12]


def baseline_dir(baselines: Path, root: Path) -> Path:
    return baselines / root_slug(root)


def latest_baseline(directory: Path) -> Path | None:
    files = sorted(directory.glob("baseline_v*.json"), key=lambda p: int(p.stem.split("_v")[1]))
    return files[-1] if files else None


def snapshot_file(path: Path, root: Path, policy: Policy) -> dict[str, Any]:
    h = policy.raw["hashing"]
    s = hash_file(path, h["chunk_size"], h["max_retries"], root=root)
    return {"sha256": s.sha256, "size": s.size, "mtime_ns": s.mtime_ns,
            "inode": s.inode, "device": s.device, "mode": s.mode}


def scan(root: Path, policy: Policy, recursive: bool = True) -> tuple[dict[str, dict], dict[str, str]]:
    """Return (entries by posix relative path, errors by relative path)."""
    from .detection.entropy import file_entropy
    root = root.resolve()
    excl = policy.raw.get("exclusions", [])
    limit = policy.raw["hashing"]["max_file_size_mb"] * 1024 * 1024
    samp = policy.raw["detection"]["entropy_sample_bytes"]
    entries: dict[str, dict] = {}
    errors: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if not recursive:
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames
                       if not os.path.islink(os.path.join(dirpath, d))
                       and not excluded(os.path.relpath(os.path.join(dirpath, d), root).replace(os.sep, "/"), excl)]
        for fn in filenames:
            full = Path(dirpath) / fn
            rel = full.relative_to(root).as_posix()
            if excluded(rel, excl):
                continue
            if full.is_symlink():
                errors[rel] = "symlink skipped"
                continue
            try:
                if full.stat().st_size > limit:
                    errors[rel] = "exceeds max_file_size_mb"
                    continue
                e = snapshot_file(full, root, policy)
                e["entropy"] = file_entropy(full, samp).entropy
                entries[rel] = e
            except (HashError, OSError) as ex:
                errors[rel] = str(ex)
                log.warning("verification failed: %s (%s)", rel, ex)
    return entries, errors
