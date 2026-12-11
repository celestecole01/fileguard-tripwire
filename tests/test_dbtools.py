"""Database lifecycle helpers: migrate, status, and safe adoption of a pre-migration database."""
from __future__ import annotations
import json
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from app import dbtools, models
from app.database import Base
from app.main import app


@pytest.fixture
def db_url(tmp_path):
    return "sqlite:///" + (tmp_path / "lifecycle.db").as_posix()


def _legacy_database(url):
    """A database as the pre-migration code created it: create_all(), no recorded revision, one user."""
    engine = sa.create_engine(url)
    try:
        Base.metadata.create_all(engine)
        with engine.begin() as conn:
            conn.execute(sa.insert(models.User.__table__).values(
                username="keeper", password_hash="x", role="admin", active=True, created=models.utcnow()))
    finally:
        engine.dispose()


def _tables(url):
    engine = sa.create_engine(url)
    try:
        return set(sa.inspect(engine).get_table_names())
    finally:
        engine.dispose()


def _usernames(url):
    engine = sa.create_engine(url)
    try:
        with engine.connect() as conn:
            return conn.execute(sa.text("select username from users")).scalars().all()
    finally:
        engine.dispose()


def test_migrate_builds_a_fresh_database(db_url):
    assert dbtools.schema_state(db_url) == "empty"
    dbtools.migrate(db_url)
    assert dbtools.schema_state(db_url) == "versioned"
    assert dbtools.is_at_head(db_url)


def test_migrate_refuses_an_unversioned_database_and_changes_nothing(db_url):
    _legacy_database(db_url)
    with pytest.raises(dbtools.MigrationRefused):
        dbtools.migrate(db_url)
    assert "alembic_version" not in _tables(db_url)
    assert _usernames(db_url) == ["keeper"]


def test_adopt_requires_the_backup_confirmation(db_url):
    _legacy_database(db_url)
    with pytest.raises(dbtools.MigrationRefused, match="backup"):
        dbtools.adopt(db_url)
    assert dbtools.schema_state(db_url) == "unversioned"


def test_adopt_stamps_a_matching_database_and_keeps_its_data(db_url):
    _legacy_database(db_url)
    dbtools.adopt(db_url, backup_confirmed=True)
    assert dbtools.current_revision(db_url) == dbtools.BASELINE
    dbtools.migrate(db_url)
    assert dbtools.is_at_head(db_url)
    assert _usernames(db_url) == ["keeper"]


def test_adopt_refuses_a_database_whose_schema_has_drifted(db_url):
    _legacy_database(db_url)
    engine = sa.create_engine(db_url)
    try:
        with engine.begin() as conn:
            conn.execute(sa.text("DROP INDEX ix_users_username"))
    finally:
        engine.dispose()
    with pytest.raises(dbtools.MigrationRefused, match="differs"):
        dbtools.adopt(db_url, backup_confirmed=True)
    assert dbtools.schema_state(db_url) == "unversioned"


def test_adopt_refuses_a_database_that_is_already_versioned(db_url):
    dbtools.migrate(db_url)
    with pytest.raises(dbtools.MigrationRefused, match="nothing to adopt"):
        dbtools.adopt(db_url, backup_confirmed=True)


def test_command_line_exit_codes_and_status_output(db_url, monkeypatch, capsys):
    _legacy_database(db_url)
    monkeypatch.setattr(dbtools, "settings", SimpleNamespace(database_url=db_url))
    assert dbtools.main(["status"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["state"] == "unversioned" and report["baseline_problems"] == []
    assert dbtools.main(["migrate"]) == 2
    assert dbtools.main(["adopt"]) == 2
    assert "refused" in capsys.readouterr().err
    assert dbtools.main(["adopt", "--confirm-backup"]) == 0
    assert dbtools.main(["migrate"]) == 0


def test_the_app_refuses_to_start_on_an_unmigrated_database(monkeypatch):
    monkeypatch.setattr(dbtools, "is_at_head", lambda url: False)
    with pytest.raises(RuntimeError, match="migration"):
        with TestClient(app):
            pass
