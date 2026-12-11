"""YAML policy loading and strict validation. Invalid policy is rejected, never defaulted."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from typing import Any
import yaml

PROTECTED_PREFIXES_POSIX = ("/etc", "/bin", "/sbin", "/usr", "/boot", "/proc", "/sys", "/dev", "/var/lib")
WINDOWS_PROTECTED = ("c:\\windows", "c:\\program files", "c:\\program files (x86)", "c:\\programdata")
LEVELS = {"standard", "high", "critical", "readonly"}


class PolicyError(ValueError):
    pass


@dataclass
class Root:
    path: Path
    recursive: bool
    level: str
    canary: bool


@dataclass
class Policy:
    raw: dict[str, Any]
    roots: list[Root]

    def get(self, *keys: str) -> Any:
        cur: Any = self.raw
        for k in keys:
            cur = cur[k]
        return cur

    @property
    def version(self) -> int:
        return int(self.raw["version"])


def _require_int(d: dict, key: str, lo: int, hi: int, ctx: str) -> None:
    v = d.get(key)
    if not isinstance(v, (int, float)) or isinstance(v, bool) or not (lo <= v <= hi):
        raise PolicyError(f"{ctx}.{key} must be a number in [{lo}, {hi}], got {v!r}")


def validate(raw: dict[str, Any]) -> Policy:
    for sec in ("roots", "hashing", "monitoring", "detection", "risk", "canary", "queue"):
        if sec not in raw:
            raise PolicyError(f"missing section: {sec}")
    if not isinstance(raw.get("version"), int):
        raise PolicyError("version must be an integer")
    roots: list[Root] = []
    if not raw["roots"]:
        raise PolicyError("at least one root is required")
    for r in raw["roots"]:
        p = Path(r["path"]).expanduser().resolve()
        sp = str(p)
        low = sp.lower()
        if p == Path(p.anchor) or any(sp == x or sp.startswith(x + "/") for x in PROTECTED_PREFIXES_POSIX):
            raise PolicyError(f"unsafe monitoring root: {sp}")
        if any(low == w or low.startswith(w + "\\") for w in WINDOWS_PROTECTED):
            raise PolicyError(f"unsafe monitoring root: {sp}")
        if r.get("level", "standard") not in LEVELS:
            raise PolicyError(f"invalid level for {sp}")
        roots.append(Root(p, bool(r.get("recursive", True)), r.get("level", "standard"), bool(r.get("canary", False))))
    h, d = raw["hashing"], raw["detection"]
    _require_int(h, "chunk_size", 4096, 64 * 1024 * 1024, "hashing")
    _require_int(h, "max_retries", 0, 20, "hashing")
    for k in ("mass_modify_files", "mass_rename_files", "mass_delete_files", "mass_modify_dirs"):
        _require_int(d, k, 1, 1_000_000, "detection")
    _require_int(d, "window_seconds", 1, 3600, "detection")
    _require_int(d, "entropy_threshold", 1, 8, "detection")
    sev = raw["risk"]["severity"]
    if not (sev["low"] <= sev["medium"] <= sev["high"] <= sev["critical"]):
        raise PolicyError("severity boundaries must be ascending")
    for k, v in raw["risk"]["weights"].items():
        if not isinstance(v, int) or not 0 <= v <= 100:
            raise PolicyError(f"risk weight {k} must be an integer in [0, 100]")
    return Policy(raw, roots)


def load_policy(path: str | Path) -> Policy:
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f)
    except (OSError, yaml.YAMLError) as e:
        raise PolicyError(f"cannot load policy: {e}") from e
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a mapping")
    return validate(raw)
