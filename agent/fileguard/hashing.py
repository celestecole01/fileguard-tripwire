"""Race-aware, chunked SHA-256 hashing with file-identity checks."""
from __future__ import annotations
import hashlib
import os
import stat as _stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class FileSnapshot:
    sha256: str
    size: int
    mtime_ns: int
    inode: int
    device: int
    mode: int


class HashError(Exception):
    """Raised when a file cannot be hashed stably."""


def file_identity(st: os.stat_result) -> tuple[int, int]:
    return (st.st_dev, st.st_ino)


def hash_file(path: Path, chunk_size: int = 1 << 20, max_retries: int = 3,
              retry_delay: float = 0.2, root: Optional[Path] = None) -> FileSnapshot:
    """Hash a regular file; retries if it changes during the read.

    Symlinks are refused (O_NOFOLLOW where available). If ``root`` is given the
    resolved path must stay inside it.
    """
    if root is not None:
        rp = Path(os.path.realpath(path))
        if os.path.commonpath([str(rp), str(Path(root).resolve())]) != str(Path(root).resolve()):
            raise HashError(f"path escapes root: {path}")
    if os.path.islink(path):
        raise HashError(f"symlink not followed: {path}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    last_err: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            fd = os.open(path, flags)
        except OSError as e:
            last_err = e
            time.sleep(retry_delay)
            continue
        try:
            before = os.fstat(fd)
            if not _stat.S_ISREG(before.st_mode):
                raise HashError(f"not a regular file: {path}")
            h = hashlib.sha256()
            total = 0
            while True:
                buf = os.read(fd, chunk_size)
                if not buf:
                    break
                h.update(buf)
                total += len(buf)
            after = os.fstat(fd)
        except OSError as e:
            last_err = e
            time.sleep(retry_delay)
            continue
        finally:
            os.close(fd)
        stable = (before.st_size == after.st_size == total and before.st_mtime_ns == after.st_mtime_ns
                  and file_identity(before) == file_identity(after))
        if stable:
            return FileSnapshot(h.hexdigest(), total, after.st_mtime_ns, after.st_ino, after.st_dev,
                                after.st_mode & 0o777)
        last_err = HashError("file changed while hashing")
        time.sleep(retry_delay)
    raise HashError(f"verification failed for {path}: {last_err}")
