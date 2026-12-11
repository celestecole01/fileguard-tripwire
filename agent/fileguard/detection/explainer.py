"""Human-readable explanations built from actual observed values and thresholds."""
from __future__ import annotations
import datetime as dt
from typing import Any

WHY = {
    "mass_modification": "Ransomware rewrites many files in a short time; users rarely do.",
    "mass_rename": "Bulk renaming is typical when malware appends a new extension to every file.",
    "mass_deletion": "Bulk deletion can indicate destructive malware or cleanup of originals after encryption.",
    "suspicious_extension": "Many files given the same unfamiliar extension suggests systematic renaming.",
    "entropy_increase": "Encrypted or compressed content is high-entropy, but legitimate files can be too, so this only supports other evidence.",
    "unauthorized_modification": "The file hash no longer matches the trusted baseline and no approval exists.",
    "critical_file_modification": "The file is in a directory the administrator marked critical.",
    "canary_modification": "Nothing legitimate should touch a decoy file.",
    "canary_deletion": "Nothing legitimate should delete a decoy file.",
}


def _t(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat(timespec="seconds")


def explain(inc: Any, risk: Any, thresholds: dict[str, float], policy_version: int) -> dict[str, Any]:
    names = sorted(inc.indicators)
    return {
        "what_happened": f"{len(names)} indicator(s) triggered across {len(inc.files)} file(s): {', '.join(names)}.",
        "files_involved": sorted(inc.files)[:50],
        "when": {"first": _t(inc.first_ts), "last": _t(inc.last_ts)},
        "indicators": [{"name": n, "observed": inc.indicators[n]["observed"],
                        "threshold": inc.indicators[n]["threshold"],
                        "detail": inc.indicators[n].get("detail", "")} for n in names],
        "severity_calculation": f"Sum of weights {risk.breakdown} capped at 100 = {risk.score} -> {risk.severity}.",
        "why_suspicious": [WHY.get(n, "") for n in names],
        "investigate": [
            "Confirm whether the change was authorized (software update, user edit).",
            "Preserve logs and review the file timeline before approving any baseline change.",
            "Check endpoint security telemetry; consider network isolation if activity continues.",
            "Restore from a verified backup only after investigation.",
        ],
        "caveat": "A risk score is a prioritization aid, not proof of ransomware.",
        "policy_version": policy_version,
    }
