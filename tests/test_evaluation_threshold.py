"""The evaluator's default threshold counts LOW incidents; MEDIUM must still be selectable and is recorded."""
from __future__ import annotations
import csv
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "evaluate_detection.py"
T = 1_700_000_000.0


def _inputs(tmp_path):
    log = tmp_path / "sim.jsonl"
    rows = [{"ts": T, "scenario": "tamper_single", "label": "malicious"},
            {"ts": T + 100, "scenario": "normal_create", "label": "benign"}]
    log.write_text("\n".join(json.dumps(r) for r in rows))
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"version": "1.0.0", "incidents": [{"severity": "LOW", "first_ts": T + 1}]}))
    return log, report


def _run(tmp_path, *extra):
    log, report = _inputs(tmp_path)
    out = tmp_path / "out"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--sim-log", str(log), "--report", str(report),
                           "--out", str(out), *extra], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout), out


def test_default_threshold_counts_a_low_incident_as_a_detection(tmp_path):
    summary, out = _run(tmp_path)
    assert summary["min_severity"] == "LOW"
    assert (summary["TP"], summary["FN"], summary["FP"], summary["TN"]) == (1, 0, 0, 1)
    with open(out / "evaluation.csv", newline="") as f:
        assert {row["min_severity"] for row in csv.DictReader(f)} == {"LOW"}


def test_explicit_medium_threshold_ignores_the_same_low_incident(tmp_path):
    summary, out = _run(tmp_path, "--min-severity", "MEDIUM")
    assert summary["min_severity"] == "MEDIUM"
    assert (summary["TP"], summary["FN"]) == (0, 1)
    meta = json.loads((out / "evaluation.json").read_text())["meta"]
    assert meta["config"]["min_severity"] == "MEDIUM"
