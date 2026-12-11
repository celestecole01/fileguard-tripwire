# Database schema and migrations

The backend schema is managed with Alembic. The application no longer creates tables itself: at startup it checks that
the database is at the latest revision and refuses to start otherwise. Migrations are applied by a separate step.

## Commands

Run from `backend/` (or `/srv` in the container). The database comes from `DATABASE_URL`.

```bash
python -m app.dbtools status                    # state, current and head revision, any baseline problems
python -m app.dbtools migrate                   # bring an empty or versioned database to the latest revision
python -m app.dbtools adopt --confirm-backup    # record the baseline on a database created before migrations existed
```

Exit codes: `0` success, `2` refused (nothing was changed).

## Fresh installation

Nothing to do. The backend container runs `migrate` before it starts the server, which builds all tables on an empty
database. Outside Docker, run `python -m app.dbtools migrate` once before `uvicorn app.main:app`.

## Upgrading a database created before migrations existed

A database created by the earlier `create_all()` startup has tables but no recorded revision. `migrate` refuses it so
that it never tries to recreate tables that already exist, and the container stops with a message.

1. Stop the backend and **back up the database** (for PostgreSQL, `pg_dump`; for SQLite, copy the file).
2. Run `python -m app.dbtools status`. For an unversioned database it lists `baseline_problems`, the structural
   differences from the baseline schema. An empty list means it matches.
3. Run `python -m app.dbtools adopt --confirm-backup`. It repeats the comparison and records revision `0001` only if the
   schema matches. If it reports differences it changes nothing; resolve them by hand or restore, then retry.
4. Run `python -m app.dbtools migrate` to apply any later revisions, then start the backend.

With Compose: `docker compose run --rm backend python -m app.dbtools adopt --confirm-backup`.

What the comparison checks: tables, columns, nullability, indexes, unique constraints and foreign keys. It does not
compare column types, because PostgreSQL and SQLite report types differently; it does not compare server defaults or
check data. Stamping records a revision; it never changes the schema or the data.

## Changing the schema

1. Edit `backend/app/models.py`.
2. Generate a draft from `backend/`: `alembic revision --autogenerate -m "short description"`.
3. **Read and edit the draft.** Autogenerate misses renames (it emits drop and add, which loses data), server
   defaults and some constraint changes. Add data migrations by hand where existing rows need new values.
4. Never edit a revision that has been applied anywhere; add a new one.
5. Run `pytest tests/test_migrations.py tests/test_dbtools.py`. The drift test fails if the models and the migrations
   disagree.

SQLite cannot alter most column properties in place; `env.py` enables Alembic batch mode for SQLite so a table is
rebuilt where needed. PostgreSQL alters in place.

## Rules

- The baseline revision `0001` refuses to downgrade because that would drop every table.
- Apply migrations from one place (the container start or a deployment step), not from several server workers.
- Back up before every upgrade of a database that holds data you care about.

## Not verified

The migrations and these commands have been tested only in the way the test suite describes, and the suite has not been
run. In particular nothing has been exercised against PostgreSQL.
