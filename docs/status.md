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
| Dashboard | Implemented, not built or run |
| Scripts: simulator, evaluation, benchmark | Implemented, not executed |
| Tests (agent, backend, end-to-end, simulation) | Written, not executed |
| Docker Compose and Dockerfiles | Written, not built |
| Optional: Sysmon or auditd integration, canary read detection | Not implemented |
| Optional: Isolation Forest anomaly module | Not implemented |
| Alembic migrations, `package-lock.json` | Intentionally not created |

## Known issues found while reviewing the code

1. **Out-of-order delivery can lower an incident's severity.** The backend overwrites an incident's severity and score
   with whichever event arrives last. A retry that delivers older events after newer ones can downgrade a CRITICAL
   incident. Fix: keep the maximum, or compare event times.
2. **`mass_modify_dirs` has no effect.** The detector requires only one directory; the value appears in the detail text.
3. **Evaluation default hides LOW alerts.** Single-file tampering and deletion score LOW and count as misses unless
   `--min-severity LOW` is used.
4. **Remote jobs are not executed.** Scan, verify and approve requests from the dashboard are recorded and audited only.
5. **Policies stored in the backend are not pulled by agents.** Agents read their local YAML policy.
6. **Central file records exist only for files that produced events.** The dashboard cannot show untouched files or canaries.
7. **`SECRET_KEY` is read but unused.** Tokens are random and stored hashed; a missing value only logs a warning.
8. **Rate limiting** is in memory, per process, and keyed by client address (all clients share one address behind a proxy).
9. **`GET /api/system/status` is unauthenticated.**
10. **Schema is created with `create_all`;** there are no migrations.

## Testing strategy

- Agent unit tests use temporary directories and isolated state; run them from `agent/`.
- Backend tests run the real app on a throwaway SQLite database, with limiters reset between tests.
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
- [ ] `docker compose up --build` starts all three services healthy
- [ ] Dashboard login works and every page loads against real data
- [ ] Register an agent, run the five-step demo, and see the incident in the dashboard
- [ ] Offline test: stop the backend, generate an incident, restart the backend, confirm delivery without duplicates
- [ ] Baseline tamper test: edit a manifest and confirm `BASELINE AUTHENTICATION FAILED`
- [ ] Run the evaluation and benchmark scripts and keep their reports
- [ ] Resolve or consciously accept each known issue above

## Future enhancements

- Agent pulls policy and executes approved remote jobs.
- Auditd and Sysmon integration for canary read detection.
- Severity merge by maximum and event time in the backend.
- TLS termination in the Compose deployment; per-user rate limits; refresh tokens.
- Optional, non-authoritative anomaly detector clearly separated from the deterministic rules.
