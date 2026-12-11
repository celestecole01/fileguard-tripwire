# Operations: modes, LAN setup, troubleshooting

## Agent commands

The `--policy` option goes before the command. The default policy is `config/policy.example.yaml` relative to the
current directory (or `FILEGUARD_POLICY`), so run from the repository root.

| Command | Purpose |
|---|---|
| `fileguard init [--path DIR]` | Scan and write the next authenticated baseline version |
| `fileguard baseline list\|verify` | List manifests or confirm the latest one authenticates |
| `fileguard baseline approve --reason TEXT [--files ...] [--admin NAME]` | Accept selected current changes into a new baseline version (audited) |
| `fileguard scan` | Compare now against the baseline; exit code 1 when changes exist |
| `fileguard watch` | Monitor, reconcile, deliver events, send heartbeats |
| `fileguard canary create\|verify\|rotate` | Manage decoy files |
| `fileguard incidents [--explain]` | Show local incidents |
| `fileguard status` | Identity, queue depth, last scan, audit-chain check |
| `fileguard report --format json\|csv [--out FILE]` | Export local incidents and state |
| `fileguard register [--url URL]` | Enrol with the backend |

Baseline changes are never accepted automatically. `approve` needs a reason and writes an audit record.

## Mode 1: standalone offline

Use only the agent. Nothing needs a network. Events accumulate in the local queue and are visible with
`fileguard incidents` and `fileguard report`.

## Mode 2: single computer

Run Compose (or the backend and `npm run dev`) on the same machine, register the agent against `http://localhost:8000`,
and open http://localhost:5173.

## Mode 3: multi-agent lab over the LAN

1. On the server set `BACKEND_BIND=0.0.0.0` (and `FRONTEND_BIND` if administrators use another machine) in `.env`.
2. Open only the needed ports to the lab subnet in the host firewall.
3. Put a TLS reverse proxy in front of the backend and use `https://` URLs. Without TLS, tokens and events cross the
   network in clear text.
4. On each endpoint: set `FILEGUARD_BACKEND_URL` and `FILEGUARD_ENROLLMENT_KEY`, run `fileguard register`, then
   `fileguard watch`.
5. In the dashboard, check **Endpoints** shows each host as online. Revoke a lost machine or rotate a token there.

### Rate limits and proxies

Login attempts (10 per minute) and event ingestion (300 per minute) are limited per client address. In the Compose
setup the dashboard's nginx container has the fixed address `172.31.77.10`, nginx sends `X-Forwarded-For`, and the
backend trusts that header only from that address (`FORWARDED_ALLOW_IPS` in `docker-compose.yml`), so each browser
is limited separately. Agents connect to the backend directly and are limited by their own addresses.

If you add your own TLS reverse proxy in front of the backend, append its address to `FORWARDED_ALLOW_IPS` (comma
separated) and make sure it sets `X-Forwarded-For`. Otherwise every client appears to come from the proxy and shares one
limit. Never list an address that untrusted machines can send from. Limits are kept in memory per process, which suits
the single-worker setup used here.

## Troubleshooting

| Symptom | Likely cause and action |
|---|---|
| `INVALID POLICY (refusing to start...)` | The YAML failed validation. Fix the named field; the agent never falls back to a weaker policy. |
| `no baseline for ...; run: fileguard init` | Create a baseline first. |
| `BASELINE AUTHENTICATION FAILED` | The manifest was edited or the key differs. Do not simply re-run `init`; investigate. The failure is audited. |
| `registration failed: HTTP 401` | Wrong enrollment key. |
| `registration failed: HTTP 409` | Already registered. Rotate the token from the dashboard instead. |
| `registration failed: HTTP 503` | The backend has no `ENROLLMENT_KEY`. |
| Compose says to set a variable | Fill the empty value in `.env`. |
| Compose reports a network or address conflict | `172.31.77.0/24` is in use. Change the subnet, the frontend address and `FORWARDED_ALLOW_IPS` together. |
| Cannot sign in | The first admin is created only when no users exist and `BOOTSTRAP_ADMIN_PASSWORD` is set. Check `docker compose logs backend`. |
| Dashboard shows `Backend: unreachable` | Backend not running, wrong port, or the proxy target is wrong. |
| HTTP 429 | Rate limit hit. Wait a minute. |
| Agent shows queue depth growing | Backend unreachable or token invalid. Events are kept; check `fileguard status`. |
| `missing sandbox marker` | The simulator only works in a workspace created with `--init-sandbox`. |
| Linux watcher errors on big trees | Raise `fs.inotify.max_user_watches`. |
| Windows blocks `Activate.ps1` | Use the process-scope execution policy command in the Windows guide. |

## Backups and retention

Back up the agent's manifest key and baselines off the host: a key kept only on the monitored machine cannot defend
against an attacker who controls that machine. Back up the PostgreSQL volume (`pgdata`) for backend data.
`docker compose down -v` deletes that volume.
