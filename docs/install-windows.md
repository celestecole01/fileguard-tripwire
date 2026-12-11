# Windows 11 installation

Nothing here has been tested on Windows. Report any command that fails.

## Prerequisites

- Python 3.11 or newer from python.org (tick "Add python.exe to PATH").
- Git. Node.js 20 only if you run the dashboard without Docker. Docker Desktop only for Compose.
- A normal (non-administrator) account is enough for monitoring your own folders.

## Agent

```powershell
git clone https://github.com/celestecole01/fileguard-tripwire.git
cd fileguard-tripwire
git checkout full-implementation
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e agent pytest pytest-cov
fileguard status
```

If activation is blocked: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned`.

Agent state lives in `%USERPROFILE%\.fileguard` (override with `FILEGUARD_HOME`). It holds the baseline manifests,
the manifest key and, after registration, the agent token. Restrict it to your account:

```powershell
icacls "$env:USERPROFILE\.fileguard" /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F"
```

POSIX permission bits (`0600`) are not enforced on Windows, so the ACL step matters.

## Safe demo on Windows

```powershell
python scripts\simulate_file_activity.py --scenario setup --files 20 --init-sandbox
fileguard canary create
fileguard init
fileguard watch
```

Run scenarios from a second PowerShell window; see [demo.md](demo.md).

## Backend and dashboard

With Docker Desktop, follow the Compose steps in the [README](../README.md). Without Docker:

```powershell
cd backend
pip install -r requirements.txt
$env:ENROLLMENT_KEY = "choose-a-long-random-value"
$env:BOOTSTRAP_ADMIN_PASSWORD = "at-least-12-characters"
uvicorn app.main:app --port 8000
```

```powershell
cd frontend
npm install
npm run dev
```

## Connect the agent

```powershell
$env:FILEGUARD_BACKEND_URL = "http://localhost:8000"
$env:FILEGUARD_ENROLLMENT_KEY = "the same ENROLLMENT_KEY"
fileguard register
fileguard watch
```

## Run at startup (Task Scheduler, untested)

Create a dedicated low-privilege account, give it read access to the monitored folders and write access to its own
`FILEGUARD_HOME`, then register a task that runs `fileguard.exe watch` at startup under that account. Example:

```powershell
schtasks /Create /TN "FileGuardAgent" /SC ONSTART /RU "LABPC\fileguard" /RP * `
  /TR "C:\fileguard-tripwire\.venv\Scripts\fileguard.exe watch"
```

Set `FILEGUARD_POLICY`, `FILEGUARD_HOME` and the backend variables for that account. Avoid running as SYSTEM.

## Platform notes

- Rename detection uses file identity. Whether Windows file IDs behave as the code expects is unverified.
- Creating symlinks needs Developer Mode or elevation; tests that need symlinks skip themselves otherwise.
- Optional Windows Event Log or Sysmon integration for canary reads is **not implemented**.
