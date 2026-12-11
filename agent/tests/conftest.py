"""Shared fixtures. Every test uses isolated temporary directories."""
from __future__ import annotations
import sys
from pathlib import Path

import pytest
import yaml

AGENT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AGENT_DIR))
EXAMPLE_POLICY = AGENT_DIR.parent / "config" / "policy.example.yaml"

from fileguard import scanner  # noqa: E402
from fileguard.event_processor import EventProcessor  # noqa: E402
from fileguard.event_queue import EventQueue  # noqa: E402
from fileguard.policy import validate  # noqa: E402
from fileguard.state_store import StateStore  # noqa: E402


@pytest.fixture
def raw_policy(tmp_path):
    raw = yaml.safe_load(EXAMPLE_POLICY.read_text())
    root = tmp_path / "root"
    root.mkdir()
    raw["roots"] = [{"path": str(root), "recursive": True, "level": "standard", "canary": True}]
    return raw


@pytest.fixture
def policy(raw_policy):
    return validate(raw_policy)


@pytest.fixture
def root(policy):
    return policy.roots[0]


@pytest.fixture
def make_files(root):
    def _make(n: int, prefix: str = "doc", ext: str = "txt"):
        out = []
        for i in range(n):
            p = root.path / f"{prefix}_{i:02d}.{ext}"
            p.write_text(f"file {i}\n" + "lorem ipsum dolor sit amet\n" * 50)
            out.append(p)
        return out
    return _make


@pytest.fixture
def stores(tmp_path):
    d = tmp_path / "state"
    d.mkdir()
    store, queue = StateStore(d / "state.db"), EventQueue(d / "queue.db")
    yield store, queue
    store.conn.close()
    queue.conn.close()


@pytest.fixture
def make_processor(policy, root, stores):
    """Builds a baseline from the CURRENT directory state, then returns a processor."""
    store, queue = stores

    def _make():
        baseline, _ = scanner.scan(root.path, policy, root.recursive)
        return EventProcessor(root, policy, baseline, store, queue)
    return _make
