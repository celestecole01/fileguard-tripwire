# FileGuard: File Integrity Ransomware Tripwire

A host-based file integrity monitor and ransomware early-warning platform for college labs and small offices. An
endpoint agent verifies files against an HMAC-authenticated SHA-256 baseline, watches the filesystem, scores
ransomware-like behaviour with explainable rules, and optionally reports to a central FastAPI backend with a React
dashboard.

> **Status: written, not yet executed.** No part of this code has been run, tested, or checked on Windows or Linux.
> Read [docs/status.md](docs/status.md) before relying on anything here. Test files exist, but no test result is claimed.

## Components

| Component | Path | Purpose |
|---|---|---|
| Endpoint agent | `agent/` | Baseline, hashing, watcher, detection engine, canaries, offline queue, CLI |
| Backend | `backend/` | Authenticated ingestion, storage, incident workflow, metrics, policies, audit log |
| Dashboard | `frontend/` | React + Tailwind + Recharts security operations UI |
| Scripts | `scripts/` | Sandbox-only simulator, detection evaluation, performance benchmark |
| Tests | `agent/tests/`, `tests/` | Agent unit tests; backend, end-to-end and simulation tests |

## Operating modes

1. **Standalone offline.** The agent alone: baseline, watch, detect, report. No backend, no network.
2. **Single computer.** Agent plus local backend and dashboard on the same machine.
3. **Multi-agent lab.** Many endpoints report to one backend over the LAN (see [docs/operations.md](docs/operations.md)).

Backend failure never disables local detection; events wait in a durable local queue.

## Quick start: standalone agent (safe demo)

Requires Python 3.11 or newer. Run everything from the repository root. Windows users: see
[docs/install-windows.md](docs/install-windows.md); Ubuntu users: [docs/install-ubuntu.md](docs/install-ubuntu.md).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e agent pytest pytest-cov

# 1. create a disposable sandbox with synthetic files (the policy monitors data/simulation_workspace)
python scripts/simulate_file_activity.py --scenario setup --files 20 --init-sandbox

# 2. canary tripwires, then the trusted baseline (include the canaries)
fileguard canary create
fileguard init
fileguard baseline verify

# 3. start monitoring (Ctrl+C to stop); in another terminal run a scenario
fileguard watch
python scripts/simulate_file_activity.py --scenario mass_rename --files 10

# 4. review
fileguard incidents --explain
```

The full five-step demonstration, evaluation and benchmarking are in [docs/demo.md](docs/demo.md).

## Quick start: backend and dashboard

### With Docker Compose

```bash
cp .env.example .env        # then fill in POSTGRES_PASSWORD, ENROLLMENT_KEY, BOOTSTRAP_ADMIN_PASSWORD
docker compose up --build -d
docker compose ps           # wait for the services to report healthy
```

| What | URL |
|---|---|
| Dashboard | http://localhost:5173 |
| Backend API | http://localhost:8000 |
| Swagger UI | http://localhost:8000/docs |
| Health check | http://localhost:8000/api/health |

Sign in with `BOOTSTRAP_ADMIN_USER` / `BOOTSTRAP_ADMIN_PASSWORD`. PostgreSQL is not published to the host.

### Without Docker (SQLite)

```bash
cd backend && pip install -r requirements.txt
ENROLLMENT_KEY=<choose-one> BOOTSTRAP_ADMIN_PASSWORD=<12+ chars> uvicorn app.main:app --port 8000
# in another terminal
cd frontend && npm install && npm run dev      # http://localhost:5173, proxies /api to :8000
```

### Connect an agent

```bash
export FILEGUARD_BACKEND_URL=http://localhost:8000
export FILEGUARD_ENROLLMENT_KEY=<the ENROLLMENT_KEY value>
fileguard register          # stores a per-endpoint token in ~/.fileguard/agent_token
fileguard watch             # events and heartbeats now flow to the backend
```

## Testing

```bash
# agent tests
cd agent && pytest -v
cd agent && pytest --cov=fileguard --cov-report=term-missing

# backend, end-to-end and simulation tests (from the repository root; needs agent and backend dependencies)
pip install -r backend/requirements.txt
pytest tests -v
pytest tests --cov=backend/app --cov-report=term-missing
```

Run the two suites as separate commands: both define a `conftest.py`.

## Documentation

- [Architecture and diagrams](docs/architecture.md)
- [Windows 11 installation](docs/install-windows.md) and [Ubuntu installation](docs/install-ubuntu.md)
- [Operations: modes, LAN setup, troubleshooting](docs/operations.md)
- [Security, hardening and limitations](docs/security.md)
- [Demonstration, simulation, evaluation and benchmarks](docs/demo.md)
- [Viva preparation](docs/viva.md)
- [Implementation status, known issues, verification checklist](docs/status.md)

## What FileGuard does not claim

- It does not detect every file read; standard filesystem notifications do not report reads.
- A high entropy value alone is never treated as proof of ransomware.
- The local HMAC key does not protect against an attacker with administrator or root access to the endpoint.
- Metrics from the simulator are controlled-simulation results, not real-world detection performance.
