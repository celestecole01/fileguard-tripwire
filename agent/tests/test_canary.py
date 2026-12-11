"""Canary generation, state checks and tripwire behaviour through the event processor."""
from __future__ import annotations
import json
import os
from pathlib import Path

import pytest

from fileguard.canary import check_canary, create_canary, export_registry

T0 = 1_700_000_000.0


def test_create_writes_synthetic_file_with_matching_hash(root):
    import hashlib
    c = create_canary(root.path, "Lab_Configuration.txt")
    data = Path(c.path).read_bytes()
    assert f"canary_id={c.canary_id}".encode() in data and b"SYNTHETIC" in data
    assert hashlib.sha256(data).hexdigest() == c.sha256


def test_create_refuses_overwrite(root):
    create_canary(root.path, "a.txt")
    with pytest.raises(FileExistsError):
        create_canary(root.path, "a.txt")


@pytest.mark.parametrize("name", ["../escape.txt", "sub/dir.txt"])
def test_create_rejects_path_components(root, name):
    with pytest.raises(ValueError):
        create_canary(root.path, name)


def test_check_reports_trusted_modified_deleted(root):
    c = create_canary(root.path, "a.txt")
    assert check_canary(c) == "TRUSTED"
    Path(c.path).write_text("tampered")
    assert check_canary(c) == "MODIFIED"
    os.remove(c.path)
    assert check_canary(c) == "DELETED"


def test_registry_export(root, tmp_path):
    c = create_canary(root.path, "a.txt")
    out = tmp_path / "registry.json"
    export_registry([c], out)
    assert json.loads(out.read_text())[0]["canary_id"] == c.canary_id


def test_canary_modification_triggers_critical_incident(root, stores, make_processor):
    store, queue = stores
    c = create_canary(root.path, "Lab_Configuration.txt")
    store.add_canary(c, str(root.path))
    proc = make_processor()
    Path(c.path).write_text("tampered by test")
    out = proc.handle("modified", c.path, None, T0)
    names = {i["name"] for i in out["indicators"]}
    assert "canary_modification" in names
    assert out["risk_score"] == 95 and out["severity"] == "CRITICAL"
    assert store.canaries()[0]["state"] == "MODIFIED"
    assert queue.health()["depth"] == 1


def test_canary_deletion_scores_capped_at_100(root, stores, make_processor):
    store, _ = stores
    c = create_canary(root.path, "Project_Backup.xlsx")
    store.add_canary(c, str(root.path))
    proc = make_processor()
    os.remove(c.path)
    out = proc.handle("deleted", c.path, None, T0)
    assert "canary_deletion" in {i["name"] for i in out["indicators"]}
    assert out["risk_score"] == 100 and out["severity"] == "CRITICAL"
    assert store.canaries()[0]["state"] == "DELETED"


def test_ordinary_file_is_not_flagged_as_canary(root, stores, make_files, make_processor):
    store, _ = stores
    c = create_canary(root.path, "Lab_Configuration.txt")
    store.add_canary(c, str(root.path))
    files = make_files(1)
    proc = make_processor()
    files[0].write_text("edited")
    out = proc.handle("modified", str(files[0]), None, T0)
    assert not any(i["name"].startswith("canary") for i in out["indicators"])
