"""SHA-256 hashing, large files, race handling and path safety."""
from __future__ import annotations
import hashlib
import os

import pytest

from fileguard import hashing
from fileguard.hashing import HashError, hash_file

ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_known_vector(tmp_path):
    p = tmp_path / "a.txt"
    p.write_bytes(b"abc")
    s = hash_file(p)
    assert s.sha256 == ABC and s.size == 3


def test_empty_file(tmp_path):
    p = tmp_path / "e.txt"
    p.write_bytes(b"")
    assert hash_file(p).sha256 == EMPTY


def test_large_file_chunked_matches_hashlib(tmp_path):
    data = os.urandom(1024) * 5120  # 5 MiB
    p = tmp_path / "big.bin"
    p.write_bytes(data)
    assert hash_file(p, chunk_size=4096).sha256 == hashlib.sha256(data).hexdigest()


def test_chunk_size_does_not_change_digest(tmp_path):
    p = tmp_path / "c.bin"
    p.write_bytes(os.urandom(100_000))
    assert hash_file(p, chunk_size=1000).sha256 == hash_file(p, chunk_size=1 << 20).sha256


def test_modification_changes_hash(tmp_path):
    p = tmp_path / "m.txt"
    p.write_bytes(b"one")
    before = hash_file(p).sha256
    p.write_bytes(b"two")
    assert hash_file(p).sha256 != before


def test_missing_file_raises(tmp_path):
    with pytest.raises(HashError):
        hash_file(tmp_path / "nope", max_retries=0, retry_delay=0)


def test_directory_is_not_a_regular_file(tmp_path):
    with pytest.raises(HashError):
        hash_file(tmp_path, max_retries=0, retry_delay=0)


def test_symlink_refused(tmp_path):
    target = tmp_path / "t.txt"
    target.write_bytes(b"x")
    link = tmp_path / "l.txt"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available on this platform/account")
    with pytest.raises(HashError):
        hash_file(link)


def test_path_inside_root_allowed_outside_rejected(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    inside, outside = root / "in.txt", tmp_path / "out.txt"
    inside.write_bytes(b"a")
    outside.write_bytes(b"b")
    assert hash_file(inside, root=root).size == 1
    with pytest.raises(HashError):
        hash_file(outside, root=root)


def test_change_during_hash_is_retried(tmp_path, monkeypatch):
    p = tmp_path / "race.bin"
    p.write_bytes(b"abc")
    real, calls = os.read, {"n": 0}

    def fake(fd, n):
        if calls["n"] == 0:
            with open(p, "ab") as f:
                f.write(b"more")
        calls["n"] += 1
        return real(fd, n)

    monkeypatch.setattr(hashing.os, "read", fake)
    s = hash_file(p, retry_delay=0)
    monkeypatch.undo()
    assert s.sha256 == hashlib.sha256(p.read_bytes()).hexdigest()
    assert calls["n"] > 2


def test_persistent_instability_is_reported_not_ignored(tmp_path, monkeypatch):
    p = tmp_path / "unstable.bin"
    p.write_bytes(b"abc")
    real, calls = os.read, {"n": 0}

    def fake(fd, n):
        if calls["n"] % 2 == 0:
            with open(p, "ab") as f:
                f.write(b"x")
        calls["n"] += 1
        return real(fd, n)

    monkeypatch.setattr(hashing.os, "read", fake)
    with pytest.raises(HashError):
        hash_file(p, max_retries=1, retry_delay=0)
