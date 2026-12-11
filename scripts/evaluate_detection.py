#!/usr/bin/env python3
"""Evaluate detection on LABELLED simulator runs. Controlled-simulation metrics only.

Evaluation unit: one simulator run (contiguous rows of one scenario; a gap > --gap seconds starts a new run).
Positive class: run containing >=1 operation labelled 'malicious'.
Predicted positive: >=1 agent incident of at least --min-severity whose first_ts lies in
[run_start - 1s, run_end + --grace s].
Latency: first matching incident first_ts minus first malicious operation timestamp.

--min-severity defaults to LOW, so the default question is 'did the agent flag the activity at all?'. Use MEDIUM or
higher to ask whether it was flagged at a severity that warrants urgent attention. Results at different thresholds
are not comparable; the threshold is recorded in the metadata, the summary and every per-run row.
"""
from __future__ import annotations
import argparse
import csv
import json
import platform
import statistics
import time
from pathlib import Path


def load_runs(path: Path, gap: float) -> list[dict]:
    rows = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    rows = [r for r in rows if not r.get("dry_run") and r["scenario"] not in ("setup", "cleanup")]
    rows.sort(key=lambda r: r["ts"])
    runs: list[dict] = []
    for r in rows:
        if runs and runs[-1]["scenario"] == r["scenario"] and r["ts"] - runs[-1]["end"] <= gap:
            runs[-1]["rows"].append(r)
            runs[-1]["end"] = r["ts"]
        else:
            runs.append({"scenario": r["scenario"], "start": r["ts"], "end": r["ts"], "rows": [r]})
    for i, run in enumerate(runs):
        mal = [x["ts"] for x in run["rows"] if x.get("label") == "malicious"]
        run["id"], run["positive"], run["first_malicious"] = i, bool(mal), (min(mal) if mal else None)
    return runs


def evaluate(runs: list[dict], incidents: list[dict], grace: float, min_sev: str) -> dict:
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    incs = [i for i in incidents if order.get(i["severity"], 0) >= order[min_sev]]
    tp = fp = tn = fn = 0
    lat, details = [], []
    for run in runs:
        hits = sorted(i["first_ts"] for i in incs if run["start"] - 1 <= i["first_ts"] <= run["end"] + grace)
        pred = bool(hits)
        if run["positive"] and pred:
            tp += 1
            lat.append(hits[0] - run["first_malicious"])
        elif run["positive"]:
            fn += 1
        elif pred:
            fp += 1
        else:
            tn += 1
        details.append({"run": run["id"], "scenario": run["scenario"], "actual": run["positive"], "predicted": pred,
                        "latency_s": round(hits[0] - run["first_malicious"], 3) if pred and run["positive"] else None,
                        "min_severity": min_sev})
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else None
    return {"min_severity": min_sev, "TP": tp, "FP": fp, "TN": tn, "FN": fn, "precision": prec, "recall": rec,
            "f1": f1, "false_positive_rate": fp / (fp + tn) if fp + tn else None,
            "mean_detection_latency_s": statistics.mean(lat) if lat else None,
            "max_detection_latency_s": max(lat) if lat else None, "runs": details}


def write_reports(res: dict, meta: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "evaluation.json").write_text(json.dumps({"meta": meta, "results": res}, indent=2))
    with open(out / "evaluation.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["run", "scenario", "actual", "predicted", "latency_s", "min_severity"])
        w.writeheader()
        w.writerows(res["runs"])
    rows = "".join(f"<tr><td>{r['run']}</td><td>{r['scenario']}</td><td>{r['actual']}</td><td>{r['predicted']}</td>"
                   f"<td>{r['latency_s']}</td></tr>" for r in res["runs"])
    sc = "".join(f"<li>{k}: {v}</li>" for k, v in res.items() if k != "runs")
    (out / "evaluation.html").write_text(
        f"<html><body><h1>FileGuard detection evaluation</h1><p>{meta['disclaimer']}</p>"
        f"<pre>{json.dumps(meta, indent=2)}</pre><ul>{sc}</ul>"
        f"<table border=1><tr><th>run</th><th>scenario</th><th>actual</th><th>predicted</th><th>latency s</th></tr>{rows}</table>"
        "</body></html>")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sim-log", default="data/events/simulation_log.jsonl")
    ap.add_argument("--report", required=True, help="JSON from 'fileguard report --format json'")
    ap.add_argument("--out", default="data/reports")
    ap.add_argument("--gap", type=float, default=30.0)
    ap.add_argument("--grace", type=float, default=35.0)
    ap.add_argument("--min-severity", default="LOW", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="lowest incident severity that counts as a detection (default LOW: any incident); "
                         "results at different thresholds are not comparable")
    a = ap.parse_args()
    runs = load_runs(Path(a.sim_log), a.gap)
    if len(runs) < 2 or not any(r["positive"] for r in runs) or all(r["positive"] for r in runs):
        raise SystemExit("need labelled runs with BOTH benign and malicious examples; refusing to compute metrics")
    report = json.loads(Path(a.report).read_text())
    res = evaluate(runs, report["incidents"], a.grace, a.min_severity)
    meta = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "software_version": report.get("version"),
            "os": platform.platform(), "config": vars(a), "dataset": {"runs": len(runs), "source": a.sim_log},
            "disclaimer": "Controlled simulation metrics; NOT real-world ransomware detection performance."}
    write_reports(res, meta, Path(a.out))
    print(json.dumps({k: v for k, v in res.items() if k != "runs"}, indent=2))


if __name__ == "__main__":
    main()
