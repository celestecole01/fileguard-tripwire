"""Database lifecycle: migrate to the latest revision, report status, and adopt a pre-migration database.

Usage (from the backend directory, or /srv in the container):
    python -m app.dbtools status
    python -m app.dbtools migrate
    python -m app.dbtools adopt --confirm-backup

The database comes from DATABASE_URL. `migrate` never touches a database that has tables but no recorded revision;
that case must be adopted deliberately with `adopt`, which verifies the schema first.
"""
from __future__ import annotations
import argparse
import json
import sys
import tempfile
from pathlib import Path

import sqlalchemy as sa
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import pool

from . import models  # noqa: F401  (registers every table on Base.metadata)
from .config import settings
from .database import Base

BACKEND_DIR = Path(__file__).resolve().parents[1]
BASELINE = "0001"


class MigrationRefused(RuntimeError):
    """An operation was refused because it could damage or misrepresent the database."""


def alembic_config(url: str | None = None) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    if url:
        cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    cfg.attributes["configure_logger"] = False
    return cfg


def _engine(url: str) -> sa.Engine:
    return sa.create_engine(url, poolclass=pool.NullPool)


def current_revision(url: str) -> str | None:
    engine = _engine(url)
    try:
        with engine.connect() as conn:
            return MigrationContext.configure(conn).get_current_revision()
    finally:
        engine.dispose()


def head_revision() -> str | None:
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def is_at_head(url: str) -> bool:
    return current_revision(url) == head_revision()


def schema_state(url: str) -> str:
    """'versioned' (a revision is recorded), 'unversioned' (application tables but no revision), or 'empty'."""
    if current_revision(url) is not None:
        return "versioned"
    engine = _engine(url)
    try:
        tables = set(sa.inspect(engine).get_table_names())
    finally:
        engine.dispose()
    return "unversioned" if tables & set(Base.metadata.tables) else "empty"


def _baseline_reference() -> sa.MetaData:
    """The schema revision 0001 produces, obtained by running it on a scratch SQLite file and reflecting the result."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        url = "sqlite:///" + (Path(tmp) / "baseline.db").as_posix()
        command.upgrade(alembic_config(url), BASELINE)
        engine = _engine(url)
        try:
            meta = sa.MetaData()
            meta.reflect(bind=engine)
        finally:
            engine.dispose()
    meta.remove(meta.tables["alembic_version"])
    return meta


def baseline_problems(url: str) -> list[str]:
    """Structural differences between the live database and the baseline (types are not compared across dialects)."""
    reference = _baseline_reference()
    engine = _engine(url)
    try:
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn, opts={"compare_type": False})
            diff = compare_metadata(ctx, reference)
    finally:
        engine.dispose()
    return [str(d)[:300] for d in diff]


def migrate(url: str | None = None) -> str:
    url = url or settings.database_url
    state = schema_state(url)
    if state == "unversioned":
        raise MigrationRefused(
            "the database has tables but no recorded migration revision. Run `python -m app.dbtools status`, "
            "take a backup, then `python -m app.dbtools adopt --confirm-backup`.")
    command.upgrade(alembic_config(url), "head")
    return f"database is at revision {current_revision(url)} (was {state})"


def adopt(url: str | None = None, backup_confirmed: bool = False) -> str:
    url = url or settings.database_url
    state = schema_state(url)
    if state != "unversioned":
        raise MigrationRefused(f"nothing to adopt: the database is {state}")
    if not backup_confirmed:
        raise MigrationRefused("take a backup of the database first, then re-run with --confirm-backup")
    problems = baseline_problems(url)
    if problems:
        raise MigrationRefused("the schema differs from the baseline; not stamping:\n- " + "\n- ".join(problems))
    command.stamp(alembic_config(url), BASELINE)
    return f"database stamped at revision {BASELINE}; run `migrate` to apply any later revisions"


def status(url: str | None = None) -> dict:
    url = url or settings.database_url
    state, current, head = schema_state(url), current_revision(url), head_revision()
    out = {"state": state, "current_revision": current, "head_revision": head, "up_to_date": current == head}
    if state == "unversioned":
        out["baseline_problems"] = baseline_problems(url)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.dbtools", description="FileGuard database lifecycle")
    ap.add_argument("command", choices=("status", "migrate", "adopt"))
    ap.add_argument("--confirm-backup", action="store_true", help="required by adopt: you have backed up the database")
    a = ap.parse_args(argv)
    try:
        if a.command == "migrate":
            print(migrate())
        elif a.command == "adopt":
            print(adopt(backup_confirmed=a.confirm_backup))
        else:
            print(json.dumps(status(), indent=2))
    except MigrationRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
