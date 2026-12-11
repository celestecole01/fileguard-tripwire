"""Shannon entropy with configurable head sampling."""
from __future__ import annotations
import math
import os
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class EntropyResult:
    entropy: float
    sample_size: int
    file_size: int
    status: str


def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def file_entropy(path: Path, sample_bytes: int = 1 << 20) -> EntropyResult:
    try:
        size = os.stat(path).st_size
        with open(path, "rb") as f:
            data = f.read(sample_bytes)
    except OSError as e:
        return EntropyResult(0.0, 0, 0, f"error:{type(e).__name__}")
    return EntropyResult(round(shannon(data), 4), len(data), size, "sampled" if size > len(data) else "full")


def suspicious_increase(baseline: float, current: float, threshold: float, delta: float) -> bool:
    """High absolute entropy AND a large jump. Entropy is a supporting indicator only."""
    return current >= threshold and (current - baseline) >= delta
