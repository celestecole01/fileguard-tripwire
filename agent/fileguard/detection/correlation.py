"""Group related indicators into one incident with many evidence records."""
from __future__ import annotations
import uuid
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Incident:
    incident_id: str
    agent_id: str
    first_ts: float
    last_ts: float
    indicators: dict[str, dict[str, Any]] = field(default_factory=dict)
    files: set[str] = field(default_factory=set)
    directories: set[str] = field(default_factory=set)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    revision: int = 0
    last_emit_ts: float = 0.0


class Correlator:
    def __init__(self, agent_id: str, window: int, cooldown: int, max_evidence: int = 500) -> None:
        self.agent_id, self.gap, self.cooldown, self.max_evidence = agent_id, window * 2, cooldown, max_evidence
        self.current: Incident | None = None

    def update(self, ts: float, indicators: list[dict[str, Any]], evidence: dict[str, Any]) -> tuple[Incident, bool]:
        """Return (incident, should_emit). Emits on new incident, new indicator, or after cooldown with growth."""
        inc = self.current
        if inc is None or ts - inc.last_ts > self.gap:
            inc = Incident(uuid.uuid4().hex, self.agent_id, ts, ts)
            self.current = inc
        new_indicator = False
        for ind in indicators:
            if ind["name"] not in inc.indicators:
                new_indicator = True
            inc.indicators[ind["name"]] = ind
        before = len(inc.files)
        inc.files.add(evidence["path"])
        inc.directories.add(evidence.get("directory", ""))
        if len(inc.evidence) < self.max_evidence:
            inc.evidence.append(evidence)
        inc.last_ts = ts
        grew = len(inc.files) > before
        emit = inc.revision == 0 or new_indicator or (grew and ts - inc.last_emit_ts >= self.cooldown)
        if emit:
            inc.revision += 1
            inc.last_emit_ts = ts
        return inc, emit
