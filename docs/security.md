# Security, hardening and limitations

## What the design does

- Baselines are SHA-256 manifests authenticated with HMAC-SHA256. The key is random, stored in a separate file with
  owner-only permissions, and never hard-coded.
- A changed file never becomes trusted automatically. Approval needs an explicit command, a reason, and is audited.
- Dashboard passwords use Argon2id. Session and agent tokens are random; only their SHA-256 hashes are stored.
- Roles are enforced by the backend on every request: viewer (read), analyst (acknowledge, investigate), admin (everything).
- The only unauthenticated routes are `GET /api/health` (returns just `ok`), agent registration (needs the enrollment
  key) and login. Detailed status at `GET /api/system/status` requires a signed-in user.
- Login and ingestion are rate limited per client address. Behind the bundled dashboard proxy the real client address
  comes from `X-Forwarded-For`, trusted only from the proxy container; untrusted peers cannot forge it.
- Agent events are validated for schema, path safety (no absolute paths or `..`), hash format and timestamp range, and
  bound to the authenticated agent. Request bodies over 2 MB are rejected.
- Out-of-order event delivery cannot lower an incident's severity or overwrite newer file state.
- Audit records on both agent and backend form hash chains, so edits and deletions are detectable.
- Original file contents are never uploaded. Paths are relative to the monitored root.
- Symlinks are not followed during scans or hashing, and policy roots such as `/`, `/etc` and `C:\Windows` are rejected.
- The simulator works only inside a sandbox marked with `.fileguard_sandbox` and deletes only files it created.

## Hardening checklist

- [ ] Run the agent as an unprivileged account; monitoring ordinary folders needs no administrator rights.
- [ ] Restrict `FILEGUARD_HOME` (mode `0700`, or an NTFS ACL on Windows).
- [ ] Keep an off-host copy of the manifest key and baselines.
- [ ] Use a strong `ENROLLMENT_KEY`; remove it from endpoints after registration.
- [ ] In LAN mode, terminate TLS in front of the backend; never expose PostgreSQL.
- [ ] Bind published ports to `127.0.0.1` unless LAN access is required.
- [ ] Create named users instead of sharing the bootstrap admin; use viewer or analyst for day-to-day work.
- [ ] Revoke lost endpoints and rotate tokens periodically.
- [ ] Review the audit log and run `fileguard status` (reports the audit-chain check).

## Limitations

- **Local HMAC is not tamper-proof against a compromised host.** An attacker with administrator or root access to the
  endpoint can read the key and forge a manifest. An off-host copy detects this only if you compare it.
- **Reads are invisible.** Standard filesystem notifications do not report reads; canary read detection would need
  `auditd` or Sysmon, which are not implemented.
- **Entropy is a supporting indicator.** Compressed or encrypted legitimate files are also high entropy; the score
  never rests on entropy alone.
- **A risk score is prioritisation, not proof.** The explanation says so.
- **Simulator metrics are not real-world performance.** Reports carry that disclaimer.
- **Session tokens are kept in `sessionStorage`**, readable by script running in the page; the dashboard escapes all
  output and sends a restrictive content security policy through its nginx container.
- **Rate limits are in memory and per process.** They are not shared between multiple server workers.
- **A TLS reverse proxy you add yourself must be listed in `FORWARDED_ALLOW_IPS`**, or clients behind it share one limit.
- **No TLS is configured by this project.**
