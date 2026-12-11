"""Runtime configuration: paths and secrets come from the environment."""
from __future__ import annotations
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    home: Path
    key_file: Path
    backend_url: str
    agent_token: str

    @property
    def db_path(self) -> Path:
        return self.home / "state.db"

    @property
    def baseline_dir(self) -> Path:
        return self.home / "baselines"


def _ensure_private_dir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(p, 0o700)


def load_settings() -> Settings:
    home = Path(os.environ.get("FILEGUARD_HOME", "~/.fileguard")).expanduser().resolve()
    key = Path(os.environ.get("FILEGUARD_KEY_FILE", str(home / "keys" / "manifest.key"))).expanduser().resolve()
    _ensure_private_dir(home)
    _ensure_private_dir(home / "baselines")
    _ensure_private_dir(key.parent)
    tok = os.environ.get("FILEGUARD_AGENT_TOKEN", "")
    tf = home / "agent_token"
    if not tok and tf.exists():
        tok = tf.read_text().strip()
    return Settings(home, key, os.environ.get("FILEGUARD_BACKEND_URL", ""), tok)
