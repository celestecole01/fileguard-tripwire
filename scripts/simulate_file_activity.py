#!/usr/bin/env python3
"""Safe simulator. Operates ONLY inside a sandbox directory that holds a marker file.

It never encrypts real data: 'high-entropy' content is random bytes written over
files the simulator itself created. Cleanup removes only files listed in its own
record, after validating each path.
"""
from __future__ import annotations
import argparse
import json
import os
import random
import sys
import time
from pathlib import Path

MARKER = ".fileguard_sandbox"
RECORD = ".sim_record.json"
FORBIDDEN = ("/", "/etc", "/usr", "/bin", "/home", "/root", "/var", "C:\\", "C:\\Windows")
CANARY_NAMES = ["Department_Records.docx", "Project_Backup.xlsx", "Lab_Configuration.txt",
                "Research_Notes.pdf", "Accounts_Archive.csv"]
SCENARIOS = ["normal_create", "normal_modify", "tamper_single", "delete_single", "modify_burst", "mass_rename",
             "repeated_delete", "entropy_replace", "canary_modify", "canary_delete", "combined"]


class Sim:
    def __init__(self, ws: Path, n: int, delay: float, seed: int, log: Path, dry: bool) -> None:
        self.ws, self.n, self.delay, self.dry, self.log = ws, n, delay, dry, log
        self.rng = random.Random(seed)
        self.rec_path = ws / RECORD
        self.generated: list[str] = json.loads(self.rec_path.read_text())["files"] if self.rec_path.exists() else []
        self.scenario = ""

    def _safe(self, p: Path) -> Path:
        rp = Path(os.path.realpath(p))
        if os.path.commonpath([str(rp), str(self.ws)]) != str(self.ws):
            raise RuntimeError(f"path escapes sandbox: {p}")
        if p.is_symlink():
            raise RuntimeError(f"symlink refused: {p}")
        return rp

    def _log(self, op: str, path: Path, **kw) -> None:
        row = {"ts": time.time(), "scenario": self.scenario, "op": op,
               "path": str(path.relative_to(self.ws)), "dry_run": self.dry, **kw}
        with open(self.log, "a") as f:
            f.write(json.dumps(row) + "\n")
        print(("[dry] " if self.dry else "") + f"{op} {row['path']}")
        if not self.dry:
            time.sleep(self.delay)

    def _save_record(self) -> None:
        if not self.dry:
            self.rec_path.write_text(json.dumps({"files": sorted(set(self.generated))}))

    def create_files(self, count: int, prefix: str = "doc") -> list[Path]:
        out = []
        for i in range(count):
            p = self._safe(self.ws / f"{prefix}_{i:03d}.txt")
            if not self.dry:
                p.write_text(f"synthetic document {i}\n" + "lorem ipsum dolor sit amet\n" * self.rng.randint(20, 60))
            self.generated.append(p.name)
            self._log("create", p)
            out.append(p)
        self._save_record()
        return out

    def _existing(self) -> list[Path]:
        return [self._safe(self.ws / n) for n in self.generated if (self.ws / n).exists()]

    def modify(self, p: Path, tag: str = "edit") -> None:
        if not self.dry:
            with open(p, "a") as f:
                f.write(f"\n# {tag} {self.rng.random()}\n")
        self._log("modify", p, label="benign" if tag == "edit" else "malicious")

    def noise(self, p: Path) -> None:
        if not self.dry:
            p.write_bytes(bytes(self.rng.getrandbits(8) for _ in range(8192)))
        self._log("entropy_replace", p, label="malicious")

    def rename(self, p: Path) -> Path:
        q = p.with_suffix(".simlock")
        if not self.dry:
            os.replace(p, q)
        self.generated = [q.name if g == p.name else g for g in self.generated]
        self._log("rename", p, label="malicious", new=q.name)
        return q

    def delete(self, p: Path) -> None:
        if not self.dry:
            p.unlink()
        self._log("delete", p, label="malicious")

    def canary(self, op: str) -> None:
        for name in CANARY_NAMES:
            p = self.ws / name
            if p.exists():
                self._safe(p)
                if op == "modify":
                    if not self.dry:
                        with open(p, "a") as f:
                            f.write("\ntampered\n")
                    self._log("canary_modify", p, label="malicious")
                else:
                    if not self.dry:
                        p.unlink()
                    self._log("canary_delete", p, label="malicious")
                return
        print("no canary present; run 'fileguard canary create' then 'fileguard init' first")

    def run(self, sc: str) -> None:
        self.scenario = sc
        files = self._existing()
        if sc == "normal_create":
            self.create_files(self.n, "new")
        elif sc == "normal_modify":
            [self.modify(p) for p in files[:3]]
        elif sc == "tamper_single" and files:
            self.modify(files[0], "tamper")
        elif sc == "delete_single" and files:
            self.delete(files[0])
        elif sc == "modify_burst":
            [self.modify(p, "burst") for p in files[:self.n]]
        elif sc == "mass_rename":
            [self.rename(p) for p in files[:self.n]]
        elif sc == "repeated_delete":
            [self.delete(p) for p in files[:self.n]]
        elif sc == "entropy_replace":
            [self.noise(p) for p in files[:self.n]]
        elif sc == "canary_modify":
            self.canary("modify")
        elif sc == "canary_delete":
            self.canary("delete")
        elif sc == "combined":
            sub = files[:self.n]
            [self.modify(p, "burst") for p in sub]
            [self.noise(p) for p in sub[: self.n // 2]]
            renamed = [self.rename(p) for p in sub[: self.n // 2]]
            [self.delete(p) for p in renamed[: self.n // 4]]
            self.canary("modify")
        self._save_record()

    def cleanup(self) -> None:
        for n in set(self.generated):
            p = self.ws / n
            if p.exists() and not p.is_symlink() and p.parent == self.ws:
                self._safe(p)
                if not self.dry:
                    p.unlink()
                print(("[dry] " if self.dry else "") + f"removed {n}")
        if not self.dry:
            self.rec_path.unlink(missing_ok=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace", default="data/simulation_workspace")
    ap.add_argument("--scenario", choices=SCENARIOS + ["setup", "cleanup"], required=True)
    ap.add_argument("--files", type=int, default=20)
    ap.add_argument("--delay", type=float, default=0.05)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--log", default="data/events/simulation_log.jsonl")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--init-sandbox", action="store_true", help="create the marker in a NEW/empty workspace")
    a = ap.parse_args()
    ws = Path(a.workspace).resolve()
    if str(ws) in FORBIDDEN or ws == Path.home().resolve() or len(ws.parts) < 3:
        sys.exit(f"refusing unsafe workspace: {ws}")
    if a.init_sandbox:
        if ws.exists() and any(ws.iterdir()):
            sys.exit("refusing to mark a non-empty directory as a sandbox")
        ws.mkdir(parents=True, exist_ok=True)
        (ws / MARKER).write_text("fileguard simulator sandbox\n")
    if not (ws / MARKER).exists():
        sys.exit(f"missing sandbox marker {ws / MARKER}; use --init-sandbox on an empty directory")
    Path(a.log).parent.mkdir(parents=True, exist_ok=True)
    sim = Sim(ws, a.files, a.delay, a.seed, Path(a.log), a.dry_run)
    if a.scenario == "setup":
        sim.scenario = "setup"
        sim.create_files(a.files)
    elif a.scenario == "cleanup":
        sim.cleanup()
    else:
        sim.run(a.scenario)


if __name__ == "__main__":
    main()
