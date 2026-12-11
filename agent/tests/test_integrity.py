"""Baseline comparison: modification, creation, deletion, rename, replacement, metadata."""
from __future__ import annotations
import os

from fileguard import scanner
from fileguard.detection.integrity import compare


def entry(sha="a" * 64, ino=1, dev=1, mode=0o644):
    return {"sha256": sha, "size": 1, "mtime_ns": 1, "inode": ino, "device": dev, "mode": mode}


def states(changes):
    return {(c.rel, c.state) for c in changes}


def test_identical_state_has_no_changes():
    assert compare({"a": entry()}, {"a": entry()}) == []


def test_same_inode_new_hash_is_modified():
    assert states(compare({"a": entry()}, {"a": entry(sha="b" * 64)})) == {("a", "MODIFIED")}


def test_new_inode_new_hash_is_replaced():
    assert states(compare({"a": entry()}, {"a": entry(sha="b" * 64, ino=2)})) == {("a", "REPLACED")}


def test_new_inode_same_hash_is_replaced():
    assert states(compare({"a": entry()}, {"a": entry(ino=2)})) == {("a", "REPLACED")}


def test_permission_change_is_metadata_only():
    assert states(compare({"a": entry()}, {"a": entry(mode=0o777)})) == {("a", "METADATA_CHANGED")}


def test_deleted_and_created():
    ch = compare({"a": entry(ino=1)}, {"b": entry(ino=2)})
    assert states(ch) == {("a", "DELETED"), ("b", "CREATED")}


def test_rename_detected_by_file_identity_not_name():
    ch = compare({"a": entry(ino=5)}, {"b": entry(ino=5)})
    assert len(ch) == 1 and ch[0].state == "RENAMED" and ch[0].rel == "a" and ch[0].new_rel == "b"


def test_unreadable_baseline_file_is_failure_not_deletion():
    ch = compare({"a": entry()}, {}, {"a": "locked"})
    assert states(ch) == {("a", "VERIFICATION_FAILED")}


def test_scan_records_hash_identity_and_entropy(policy, root, make_files):
    make_files(2)
    base, errs = scanner.scan(root.path, policy)
    assert not errs and len(base) == 2
    e = next(iter(base.values()))
    assert len(e["sha256"]) == 64 and {"inode", "device", "mode", "entropy"} <= set(e)


def test_real_modification_detected(policy, root, make_files):
    files = make_files(3)
    base, _ = scanner.scan(root.path, policy)
    files[0].write_text("changed")
    cur, _ = scanner.scan(root.path, policy)
    assert states(compare(base, cur)) == {(files[0].name, "MODIFIED")}


def test_real_creation_and_deletion(policy, root, make_files):
    files = make_files(3)
    base, _ = scanner.scan(root.path, policy)
    os.remove(files[0])
    (root.path / "fresh.txt").write_text("new")
    cur, _ = scanner.scan(root.path, policy)
    assert states(compare(base, cur)) == {(files[0].name, "DELETED"), ("fresh.txt", "CREATED")}


def test_real_rename(policy, root, make_files):
    files = make_files(2)
    base, _ = scanner.scan(root.path, policy)
    new = files[0].with_name("renamed.txt")
    os.rename(files[0], new)
    cur, _ = scanner.scan(root.path, policy)
    ch = compare(base, cur)
    assert len(ch) == 1 and ch[0].state == "RENAMED" and ch[0].new_rel == "renamed.txt"


def test_real_replacement_with_new_file(policy, root, make_files):
    files = make_files(2)
    base, _ = scanner.scan(root.path, policy)
    tmp = root.path / "swap.bin"
    tmp.write_text("replacement")
    os.replace(tmp, files[0])
    cur, _ = scanner.scan(root.path, policy)
    assert states(compare(base, cur)) == {(files[0].name, "REPLACED")}


def test_excluded_patterns_and_nonrecursive_scan(policy, root, make_files):
    make_files(1)
    (root.path / "scratch.tmp").write_text("x")
    sub = root.path / "sub"
    sub.mkdir()
    (sub / "deep.txt").write_text("y")
    full, _ = scanner.scan(root.path, policy, recursive=True)
    flat, _ = scanner.scan(root.path, policy, recursive=False)
    assert "scratch.tmp" not in full and "sub/deep.txt" in full
    assert "sub/deep.txt" not in flat
