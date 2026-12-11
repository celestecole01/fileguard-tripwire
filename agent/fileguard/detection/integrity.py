"""Compare a trusted baseline with the current state. Never auto-trusts changes."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional


@dataclass
class Change:
    rel: str
    state: str                    # MODIFIED CREATED DELETED RENAMED REPLACED METADATA_CHANGED VERIFICATION_FAILED
    old: Optional[dict] = None
    new: Optional[dict] = None
    new_rel: Optional[str] = None


def compare(baseline: dict[str, dict], current: dict[str, dict], errors: dict[str, str] | None = None) -> list[Change]:
    errors = errors or {}
    out: list[Change] = []
    missing = {r: e for r, e in baseline.items() if r not in current and r not in errors}
    created = {r: e for r, e in current.items() if r not in baseline}
    by_id = {(e["device"], e["inode"]): r for r, e in created.items()}
    for rel, old in list(missing.items()):
        nrel = by_id.get((old["device"], old["inode"]))
        if nrel is not None:
            out.append(Change(rel, "RENAMED", old, created.pop(nrel), nrel))
            del missing[rel]
    for rel, old in missing.items():
        out.append(Change(rel, "DELETED", old, None))
    for rel, new in created.items():
        out.append(Change(rel, "CREATED", None, new))
    for rel, err in errors.items():
        if rel in baseline:
            out.append(Change(rel, "VERIFICATION_FAILED", baseline[rel], {"error": err}))
    for rel, new in current.items():
        old = baseline.get(rel)
        if old is None:
            continue
        same_id = (old["device"], old["inode"]) == (new["device"], new["inode"])
        if old["sha256"] != new["sha256"]:
            out.append(Change(rel, "MODIFIED" if same_id else "REPLACED", old, new))
        elif old["mode"] != new["mode"]:
            out.append(Change(rel, "METADATA_CHANGED", old, new))
        elif not same_id:
            out.append(Change(rel, "REPLACED", old, new))
    return out
