"""Alembic baseline: fresh install, schema parity with the ORM models, and adoption of a create_all() database."""
from __future__ import annotations
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory

from app import models  # noqa: F401
from app.database import Base

BACKEND = Path(__file__).resolve().parents[1] / "backend"


def _cfg(url: str) -> Config:
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


@pytest.fixture
def db_url(tmp_path):
    return "sqlite:///" + (tmp_path / "migrate.db").as_posix()


def test_there_is_exactly_one_head():
    heads = ScriptDirectory.from_config(_cfg("sqlite://")).get_heads()
    assert heads == ["0001"]


def test_upgrade_on_a_fresh_database_creates_every_model_table(db_url):
    command.upgrade(_cfg(db_url), "head")
    engine = sa.create_engine(db_url)
    try:
        tables = set(sa.inspect(engine).get_table_names())
        with engine.connect() as conn:
            version = conn.execute(sa.text("select version_num from alembic_version")).scalar()
    finally:
        engine.dispose()
    assert tables == set(Base.metadata.tables) | {"alembic_version"}
    assert version == "0001"


def test_migrated_schema_has_no_drift_from_the_models(db_url):
    command.upgrade(_cfg(db_url), "head")
    engine = sa.create_engine(db_url)
    try:
        with engine.connect() as conn:
            diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    finally:
        engine.dispose()
    assert diff == [], diff


def test_existing_create_all_database_is_adopted_by_stamping_without_data_loss(db_url):
    engine = sa.create_engine(db_url)
    try:
        Base.metadata.create_all(engine)
        with engine.begin() as conn:
            conn.execute(sa.insert(models.User.__table__).values(
                username="keeper", password_hash="x", role="admin", active=True, created=models.utcnow()))
        cfg = _cfg(db_url)
        command.stamp(cfg, "head")
        command.upgrade(cfg, "head")
        with engine.connect() as conn:
            names = conn.execute(sa.text("select username from users")).scalars().all()
            version = conn.execute(sa.text("select version_num from alembic_version")).scalar()
    finally:
        engine.dispose()
    assert names == ["keeper"]
    assert version == "0001"


def test_baseline_refuses_to_downgrade(db_url):
    cfg = _cfg(db_url)
    command.upgrade(cfg, "head")
    with pytest.raises(RuntimeError):
        command.downgrade(cfg, "base")
