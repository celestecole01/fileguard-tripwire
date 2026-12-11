# Implementation status, known issues and verification

## Honest summary

Everything below was written but **has not been run**. No automated test has been executed, nothing has been
checked on Windows or Linux, the frontend has not been built, and the Docker images have not been built.

| Area | Status |
|---|---|
| Agent: hashing, baseline manifest, scanner, integrity comparison | Implemented, not executed |
| Agent: watcher, event processor, reconcile, offline queue | Implemented, not executed |
| Agent: ransomware detector, entropy, correlation, risk, explainer | Implemented, not executed |
| Agent: canaries, local audit chain, CLI | Implemented, not executed |
| Backend: auth, RBAC, ingestion, incidents, metrics, policies, audit | Implemented, not executed |
| Backend: Alembic migrations, `dbtools` (migrate, status, adopt) | Implemented, not executed; PostgreSQL never exercised |
| Dashboard | Implemented, not built or run |
| Scripts: simulator, evaluation, benchmark | Implemented, not executed |
| Tests (agent, backend, end-to-end, simulation, migrations) | Written, not executed |
| Docker Compose and Dockerfiles | Written, not built |
| Optional: Sysmon or auditd integration, canary read detection | Not implemented |
| Optional: Isolation Forest anomaly module | Not implemented |
| `package-lock.json` | Intentionally not created |

## Fixed after review (fixes are also unexecuted)

- **Out-of-order delivery** can no longer lower an incident's severity or overwrite newer file state. The incident
  keeps its highest risk score and earliest start. This assumes an incident's risk only grows as indicators accumulate.
  Tests: `tests/test_ingest_ordering.py`.
- **`mass_modify_dirs` is now enforced.** `mass_modification` needs both the file count and the directory count. The
  example policy sets it to 1, so single-folder attacks are still detected; a local policy with 2 needs two directories.
  Tests: `agent/tests/test_ransomware.py`.
- **`GET /api/system/status` now requires a signed-in user.** `GET /api/health` stays public and returns only `ok`.
  Tests: `tests/test_system_status.py`.
- **Rate limits behind the dashboard proxy** now apply per real client instead of one shared limit. nginx forwards
  `X-Forwarded-For`, the dashboard container has a fixed address, and the backend trusts the header only from that
  address. Tests: `tests/test_rate_limit_proxy.py`. This relies on uvicorn's proxy-header handling and on the pinned
  subnet `172.31.77.0/24`, neither of which has been exercised.
- **Dashboard job controls** are labelled as record-only requests: they store an audited request and never run
  anything on an endpoint or change a baseline.
- **Evaluation threshold** now defaults to LOW, so LOW incidents count as detections, and every result row records the
  threshold used. Use `--min-severity MEDIUM` to reproduce the earlier behaviour. Tests: `tests/test_evaluation_threshold.py`.
- **The unused `SECRET_KEY` setting was removed.** Tokens are random and stored hashed and passwords use Argon2id, so
  no signing key exists to configure. A `SECRET_KEY` left in an environment is ignored. The backend no longer logs the
  misleading 'ephemeral key' warning. No other module was found to read it; the existing test suite would expose a
  missed reference at startup.
- **Database migrations** replace `create_all()`. The backend refuses to start unless the database is at the latest
  revision, and the container migrates before serving. A database created by the old startup must be adopted with
  `python -m app.dbtools adopt --confirm-backup`, which verifies the schema first. See `docs/database.md`. Tests:
  `tests/test_migrations.py`, `tests/test_dbtools.py`.

## Known issues still open

1. **Remote jobs are not executed.** The dashboard only records requests; actions are taken with the agent CLI.
2. **Policies stored in the backend are not pulled by agents.** Agents read their local YAML policy.
3. **Central file records exist only for files that produced events.** The dashboard cannot show untouched files or canaries.
4. **Rate limits are in memory and per process,** so they are not shared between multiple server workers.

## Testing strategy

- Agent unit tests use temporary directories and isolated state; run them from `agent/`.
- Backend tests run the real app on a throwaway SQLite database built through the migrations, with limiters reset
  between tests.
- The end-to-end test drives the real agent pipeline into the real backend and queries the results over the API.
- Simulation tests run the simulator as a subprocess and check its safety guarantees, the evaluation maths, and that a
  simulated mass rename is detected by the agent.
- Platform-specific behaviour (POSIX permissions, symlinks, file identity, live watcher timing) must be verified on real
  Windows 11 and Ubuntu hosts.

## Verification checklist (to be completed by running the project)

- [ ] `cd agent && pytest -v` passes on Ubuntu
- [ ] `cd agent && pytest -v` passes on Windows 11
- [ ] `pytest tests -v` (repository root) passes on Ubuntu and on Windows 11
- [ ] `pytest --cov` runs for both suites; record the coverage figures
- [ ] `tests/test_migrations.py` drift test passes (the baseline matches the models)
- [ ] Migrate an empty PostgreSQL database and confirm the schema; repeat `adopt` on a PostgreSQL database built by the old startup
- [ ] `docker compose up --build` starts all three services healthy
- [ ] Dashboard login works and every page loads against real data
- [ ] From two different browsers or machines, failed logins through the dashboard are limited separately
- [ ] Register an agent, run the five-step demo, and see the incident in the dashboard
- [ ] Offline test: stop the backend, generate an incident, restart the backend, confirm delivery without duplicates
- [ ] Baseline tamper test: edit a manifest and confirm `BASELINE AUTHENTICATION FAILED`
- [ ] Run the evaluation at LOW and at MEDIUM and keep both reports
- [ ] Run the benchmark script and keep its report
- [ ] Resolve or consciously accept each open issue above

## Future enhancements

- Agent pulls policy and executes approved remote jobs.
- Auditd and Sysmon integration for canary read detection.
- TLS termination in the Compose deployment; shared rate-limit storage for multiple workers; refresh tokens.
- Optional, non-authoritative anomaly detector clearly separated from the deterministic rules.
