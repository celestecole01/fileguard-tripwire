"""HMAC-SHA256 baseline manifest authentication and versioning."""
from __future__ import annotations
import json
import os

import pytest

from fileguard import scanner
from fileguard.manifest import (ManifestError, build_manifest, load_manifest, load_or_create_key,
                                save_manifest, verify_manifest)

FILES = {"a.txt": {"sha256": "a" * 64}}


def make(key, version=1):
    return build_manifest("agent-1", "/root", version, FILES, key, 1)


def test_key_is_random_32_bytes_and_persisted(tmp_path):
    kf = tmp_path / "keys" / "manifest.key"
    k1 = load_or_create_key(kf)
    assert len(k1) == 32 and load_or_create_key(kf) == k1
    assert load_or_create_key(tmp_path / "other.key") != k1


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_key_file_is_owner_only(tmp_path):
    kf = tmp_path / "k.key"
    load_or_create_key(kf)
    assert (kf.stat().st_mode & 0o777) == 0o600


def test_roundtrip_verifies(tmp_path):
    key = load_or_create_key(tmp_path / "k")
    assert verify_manifest(make(key), key)["files"] == FILES


def test_tampered_body_rejected(tmp_path):
    key = load_or_create_key(tmp_path / "k")
    doc = make(key)
    doc["body"]["files"]["a.txt"]["sha256"] = "b" * 64
    with pytest.raises(ManifestError):
        verify_manifest(doc, key)


def test_wrong_key_rejected(tmp_path):
    k1, k2 = load_or_create_key(tmp_path / "k1"), load_or_create_key(tmp_path / "k2")
    with pytest.raises(ManifestError):
        verify_manifest(make(k1), k2)


@pytest.mark.parametrize("doc", [{}, {"body": {}}, {"hmac": "x"}, None, "text"])
def test_malformed_manifest_rejected(doc, tmp_path):
    with pytest.raises(ManifestError):
        verify_manifest(doc, load_or_create_key(tmp_path / "k"))


def test_saved_manifest_loads_and_disk_tampering_is_detected(tmp_path):
    key = load_or_create_key(tmp_path / "k")
    path = save_manifest(make(key), tmp_path / "baselines")
    assert path.name == "baseline_v1.json" and load_manifest(path, key)["agent_id"] == "agent-1"
    doc = json.loads(path.read_text())
    doc["body"]["root"] = "/elsewhere"
    path.write_text(json.dumps(doc))
    with pytest.raises(ManifestError):
        load_manifest(path, key)


def test_latest_baseline_orders_versions_numerically(tmp_path):
    key = load_or_create_key(tmp_path / "k")
    for v in (1, 2, 10):
        save_manifest(make(key, v), tmp_path / "b")
    assert scanner.latest_baseline(tmp_path / "b").name == "baseline_v10.json"
    assert scanner.latest_baseline(tmp_path / "empty") is None
