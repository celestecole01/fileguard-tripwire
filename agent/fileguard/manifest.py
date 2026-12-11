"""HMAC-SHA256 authenticated, versioned baseline manifests.

Limitation: the key is stored locally (separately, mode 0600). An attacker with
root/Administrator access to both key and manifest can forge a manifest. Keep an
off-host copy of the key and baselines for stronger protection.
"""
from __future__ import annotations
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any


class ManifestError(Exception):
    pass


def load_or_create_key(key_file: Path) -> bytes:
    if key_file.exists():
        return bytes.fromhex(key_file.read_text().strip())
    key = secrets.token_bytes(32)
    key_file.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key.hex())
    return key


def _canonical(body: dict[str, Any]) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign(body: dict[str, Any], key: bytes) -> str:
    return hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()


def build_manifest(agent_id: str, root: str, version: int, files: dict[str, dict[str, Any]],
                   key: bytes, policy_version: int) -> dict[str, Any]:
    body = {"schema": 1, "agent_id": agent_id, "root": root, "baseline_version": version,
            "created": time.time(), "policy_version": policy_version, "files": files}
    return {"body": body, "hmac": sign(body, key)}


def verify_manifest(doc: dict[str, Any], key: bytes) -> dict[str, Any]:
    try:
        body, mac = doc["body"], doc["hmac"]
    except (KeyError, TypeError) as e:
        raise ManifestError("malformed manifest") from e
    if not hmac.compare_digest(sign(body, key), str(mac)):
        raise ManifestError("manifest authentication failed")
    return body


def save_manifest(doc: dict[str, Any], directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    v = doc["body"]["baseline_version"]
    out = directory / f"baseline_v{v}.json"
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2))
    os.replace(tmp, out)
    if os.name == "posix":
        os.chmod(out, 0o600)
    return out


def load_manifest(path: Path, key: bytes) -> dict[str, Any]:
    return verify_manifest(json.loads(path.read_text()), key)
