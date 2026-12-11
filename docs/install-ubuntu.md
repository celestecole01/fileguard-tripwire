# Ubuntu 22.04 / 24.04 installation

Nothing here has been tested on Ubuntu. Report any command that fails.

## Prerequisites

The agent needs Python 3.11 or newer. Ubuntu 24.04 ships Python 3.12; Ubuntu 22.04 ships 3.10, so install 3.11 from
the deadsnakes PPA or with pyenv. The pinned dependency versions have not been verified on 3.12.

```bash
sudo apt update
sudo apt install -y git python3-venv
# Node.js 20 (only for the dashboard without Docker) and Docker (only for Compose): install from their official sources
```

## Agent

```bash
git clone https://github.com/celestecole01/fileguard-tripwire.git
cd fileguard-tripwire
git checkout full-implementation
python3 -m venv .venv && source .venv/bin/activate
pip install -e agent pytest pytest-cov
fileguard status
```

State lives in `~/.fileguard` (override with `FILEGUARD_HOME`); the agent creates it with mode `0700` and the manifest
key and agent token with mode `0600`.

## Safe demo

```bash
python scripts/simulate_file_activity.py --scenario setup --files 20 --init-sandbox
fileguard canary create
fileguard init
fileguard watch
```

Run scenarios from a second terminal; see [demo.md](demo.md).

## inotify limits

Large directory trees can exhaust the watch limit. Check and raise it if the watcher reports errors:

```bash
cat /proc/sys/fs/inotify/max_user_watches
echo fs.inotify.max_user_watches=524288 | sudo tee /etc/sysctl.d/60-fileguard.conf && sudo sysctl --system
```

## Backend and dashboard

Follow the Compose steps in the [README](../README.md), or without Docker:

```bash
cd backend && pip install -r requirements.txt
ENROLLMENT_KEY=<random> BOOTSTRAP_ADMIN_PASSWORD=<12+ chars> uvicorn app.main:app --port 8000
cd ../frontend && npm install && npm run dev
```

## Connect the agent

```bash
export FILEGUARD_BACKEND_URL=http://localhost:8000
export FILEGUARD_ENROLLMENT_KEY=<the ENROLLMENT_KEY value>
fileguard register
fileguard watch
```

## Run as a service (systemd, untested)

Create an unprivileged user, then `/etc/systemd/system/fileguard.service`:

```ini
[Unit]
Description=FileGuard agent
After=network-online.target

[Service]
User=fileguard
WorkingDirectory=/opt/fileguard-tripwire
Environment=FILEGUARD_HOME=/var/lib/fileguard
Environment=FILEGUARD_POLICY=/etc/fileguard/policy.yaml
EnvironmentFile=-/etc/fileguard/agent.env
ExecStart=/opt/fileguard-tripwire/.venv/bin/fileguard watch
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/fileguard

[Install]
WantedBy=multi-user.target
```

Put `FILEGUARD_BACKEND_URL` and, after registering, `FILEGUARD_AGENT_TOKEN` (or leave the token file in
`FILEGUARD_HOME`) where the service can read them. Create the baseline and canaries as the same user before starting.

## Platform notes

Optional `auditd` rules for canary read detection are **not implemented**. Without them, reads of a canary are invisible.
