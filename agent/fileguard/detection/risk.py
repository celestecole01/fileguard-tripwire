"""Configurable, bounded risk scoring with per-indicator breakdown."""
from __future__ import annotations
from dataclasses import dataclass


@dataclass
class RiskResult:
    score: int
    severity: str
    breakdown: dict[str, int]


class RiskEngine:
    def __init__(self, weights: dict[str, int], severity: dict[str, int], max_score: int = 100) -> None:
        self.w, self.sev, self.max = weights, severity, max_score

    def severity_for(self, score: int) -> str:
        for name in ("critical", "high", "medium", "low"):
            if score >= self.sev[name]:
                return name.upper()
        return "LOW"

    def score(self, indicator_names: set[str]) -> RiskResult:
        """Each distinct indicator counts once, so duplicates can't inflate the score."""
        breakdown = {n: self.w[n] for n in sorted(indicator_names) if n in self.w}
        total = min(sum(breakdown.values()), self.max)
        return RiskResult(total, self.severity_for(total), breakdown)
