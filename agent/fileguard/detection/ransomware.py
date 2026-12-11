"""Sliding-window behavioural detector. Emits indicators, not verdicts."""
from __future__ import annotations
from collections import deque
from dataclasses import dataclass, field
from typing import Deque


@dataclass
class Op:
    ts: float
    kind: str            # modified | renamed | deleted | created
    path: str
    directory: str
    old_ext: str = ""
    new_ext: str = ""
    size: int = 0
    entropy_jump: bool = False


@dataclass
class Indicator:
    name: str
    observed: float
    threshold: float
    files: list[str] = field(default_factory=list)
    detail: str = ""


class RansomwareDetector:
    def __init__(self, window: int, mod_files: int, mod_dirs: int, rename_files: int,
                 delete_files: int, known_ext: set[str]) -> None:
        self.window, self.mod_files, self.mod_dirs = window, mod_files, mod_dirs
        self.rename_files, self.delete_files = rename_files, delete_files
        self.known_ext = {e.lower() for e in known_ext}
        self.ops: Deque[Op] = deque()

    def add(self, op: Op) -> list[Indicator]:
        self.ops.append(op)
        while self.ops and op.ts - self.ops[0].ts > self.window:
            self.ops.popleft()
        return self.evaluate()

    def evaluate(self) -> list[Indicator]:
        out: list[Indicator] = []
        mods = {o.path: o for o in self.ops if o.kind == "modified"}
        dirs = {o.directory for o in mods.values()}
        # Both thresholds must be met: enough distinct files AND at least mod_dirs distinct directories.
        if len(mods) >= self.mod_files and len(dirs) >= self.mod_dirs:
            out.append(Indicator("mass_modification", len(mods), self.mod_files, sorted(mods),
                                 f"{len(mods)} distinct files in {len(dirs)} dir(s); policy requires at least "
                                 f"{self.mod_files} files in {self.mod_dirs} dir(s)"))
        ren = {o.path: o for o in self.ops if o.kind == "renamed"}
        if len(ren) >= self.rename_files:
            out.append(Indicator("mass_rename", len(ren), self.rename_files, sorted(ren)))
        new_exts = [o.new_ext for o in ren.values() if o.new_ext and o.new_ext != o.old_ext]
        if len(new_exts) >= max(3, self.rename_files // 2):
            top = max(set(new_exts), key=new_exts.count)
            share = new_exts.count(top) / len(new_exts)
            if share >= 0.7 and top.lower() not in self.known_ext:
                out.append(Indicator("suspicious_extension", share, 0.7, [],
                                     f"{new_exts.count(top)} files renamed to unfamiliar .{top}"))
        dele = {o.path for o in self.ops if o.kind == "deleted"}
        if len(dele) >= self.delete_files:
            out.append(Indicator("mass_deletion", len(dele), self.delete_files, sorted(dele)))
        ent = sorted({o.path for o in self.ops if o.entropy_jump})
        if ent:
            out.append(Indicator("entropy_increase", len(ent), 1, ent, "supporting indicator only"))
        return out
