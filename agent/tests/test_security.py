"""Policy validation, path safety, audit-chain integrity and data-privacy checks."""
from __future__ import annotations
import copy
import json
import os

import pytest

from fileguard import scanner
from fileguard.hashing import HashError, hash_file
from fileguard.policy import PolicyError, load_policy, validate

T0 = 1_700_000_000.0


# ---- policy validation: invalid policy is rejected, never defaulted ---------
def mutate(raw, fn):
    r = copy.deepcopy(raw)
    fn(r)
    return r


@pytest.mark.parametrize("fn", [
    lambda r: r["detection"].update(mass_modify_files=0),
    lambda r: r["detection"].update(mass_delete_files=-3),
    lambda r: r["detection"].update(window_seconds=0),
    lambda r: r["detection"].update(entropy_threshold=9),
    lambda r: r["hashing"].update(chunk_size=10),
    lambda r: r["risk"]["severity"].update(medium=90),
    lambda r: r["risk"]["weights"].update(mass_rename=101),
    lambda r: r["risk"]["weights"].update(mass_rename="high"),
    lambda r: r["roots"][0].update(level="nonsense"),
    lambda r: r.update(roots=[]),
    lambda r: r.update(version="1"),
    lambda r: r.pop("detection"),
])
def test_invalid_policy_rejected(raw_policy, fn):
    with pytest.raises(PolicyError):
        validate(mutate(raw_policy, fn))


@pytest.mark.skipif(os.name == "nt", reason="POSIX system paths")
@pytest.mark.parametrize("path", ["/", "/etc", "/usr/local", "/proc"])
def test_system_directories_rejected_as_roots(raw_policy, path):
    with pytest.raises(PolicyError):
        validate(mutate(raw_policy, lambda r: r["roots"][0].update(path=path)))


def test_unloadable_policy_files_rejected(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "missing.yaml")
    bad = tmp_path / "list.yaml"
    bad.write_text("- just\n- a list\n")
    with pytest.raises(PolicyError):
        load_policy(bad)
    broken = tmp_path / "broken.yaml"
    broken.write_text("a: [unclosed")
    with pytest.raises(PolicyError):
        load_policy(broken)


def test_example_policy_is_valid():
    from conftest import EXAMPLE_POLICY
    assert load_policy(EXAMPLE_POLICY).version == 1


# ---- path safety -----------------------------------------------------------
def test_traversal_outside_root_is_refused(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "secret.txt").write_text("s")
    with pytest.raises(HashError):
        hash_file(root / ".." / "secret.txt", root=root)


def test_symlink_escape_is_not_followed(policy, root, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("outside")
    link = root.path / "link.txt"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available on this platform/account")
    entries, errors = scanner.scan(root.path, policy)
    assert "link.txt" not in entries and errors.get("link.txt") == "symlink skipped"
    with pytest.raises(HashError):
        hash_file(link, root=root.path)


def test_events_outside_root_are_ignored(tmp_path, make_files, make_processor):
    make_files(1)
    proc = make_processor()
    outside = tmp_path / "outside.txt"
    outside.write_text("x")
    assert proc.handle("modified", str(outside), None, T0) is None
    assert proc.handle("deleted", str(outside), None, T0) is None


def test_exclusion_patterns():
    pats = ["*.tmp", ".git/**", "~$*"]
    assert scanner.excluded("a/b.tmp", pats) and scanner.excluded("~$doc.docx", pats)
    assert not scanner.excluded("a/b.txt", pats)


# ---- audit hash chain ------------------------------------------------------
def test_audit_chain_verifies_and_detects_tampering(stores):
    store, _ = stores
    for i in range(3):
        store.audit("admin", f"action{i}", "target", {"n": i})
    assert store.verify_audit() == (True, None)
    store.conn.execute("UPDATE audit SET action='forged' WHERE id=2")
    store.conn.commit()
    assert store.verify_audit() == (False, 2)


def test_audit_deletion_is_detected(stores):
    store, _ = stores
    for i in range(3):
        store.audit("admin", f"a{i}")
    store.conn.execute("DELETE FROM audit WHERE id=2")
    store.conn.commit()
    ok, bad = store.verify_audit()
    assert ok is False and bad == 3


# ---- data privacy ----------------------------------------------------------
def test_incident_events_never_contain_file_contents(make_files, make_processor):
    marker = "TOP_SECRET_CONTENT_MARKER"
    files = make_files(2)
    proc = make_processor()
    files[0].write_text(marker * 10)
    out = proc.handle("modified", str(files[0]), None, T0)
    blob = json.dumps(out, default=str)
    assert marker not in blob and str(files[0].parent) not in blob
