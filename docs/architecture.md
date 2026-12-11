# Architecture

All diagrams use Mermaid and render on GitHub.

## System architecture

```mermaid
flowchart LR
  subgraph Endpoint[Protected endpoint - host operating system]
    FS[(Monitored directories)] --> W[Watcher with debounce]
    SC[Scanner and reconcile] --> P[Event processor]
    W --> P
    MF[(HMAC baseline manifest)] --> P
    P --> DE[Detection engine]
    DE --> CR[Correlator, risk score, explainer]
    CR --> Q[(Offline queue and local state)]
  end
  Q -- bearer token --> B[FastAPI backend]
  B --> DB[(SQLite or PostgreSQL)]
  UI[React dashboard] -- REST API --> B
```

The detection engine combines integrity comparison, a sliding-window behaviour detector, Shannon entropy and canary
checks. Every part works without the backend.

## Component interaction

```mermaid
sequenceDiagram
  participant A as Agent CLI
  participant P as Event processor
  participant Q as Offline queue
  participant B as Backend
  participant D as Dashboard
  A->>B: register with enrollment key
  B-->>A: per-endpoint token, shown once
  A->>P: file event from watcher or reconcile
  P->>P: compare with baseline, score, explain
  P->>Q: enqueue incident event, idempotent by event id
  loop every few seconds
    A->>B: send queued events with bearer token
    B-->>A: accepted or duplicate
    A->>Q: mark sent
  end
  D->>B: query alerts, incidents, files, metrics
  B-->>D: stored records only
```

## Filesystem event processing

```mermaid
flowchart TD
  E[OS event] --> N[Normalize to created, modified, deleted, renamed]
  N --> DB1{Delete or rename?}
  DB1 -- yes --> H[Deliver immediately]
  DB1 -- no --> DEB[Debounce per path until writes settle]
  DEB --> H
  H --> X{Excluded or outside root?}
  X -- yes --> IGN[Ignore]
  X -- no --> HASH[Race-aware SHA-256 and entropy]
  HASH --> SAME{Same as baseline or last seen?}
  SAME -- yes --> IGN
  SAME -- no --> IND[Add indicators]
  IND --> COR[Correlate into incident]
  COR --> EM{New incident, new indicator, or growth after cooldown?}
  EM -- yes --> OUT[Emit event to queue]
  EM -- no --> HOLD[Update incident only]
  OVF[Queue overflow or watcher death] --> REC[Reconcile scan]
  REC --> H
```

## Ransomware detection logic

```mermaid
flowchart TD
  OPS[Operations in a sliding window] --> M{Distinct modified files at or above threshold?}
  M -- yes --> I1[mass_modification]
  OPS --> R{Distinct renames at or above threshold?}
  R -- yes --> I2[mass_rename]
  R --> U{Mostly one unfamiliar new extension?}
  U -- yes --> I3[suspicious_extension]
  OPS --> DL{Distinct deletions at or above threshold?}
  DL -- yes --> I4[mass_deletion]
  OPS --> EN{High entropy and large jump?}
  EN -- yes --> I5[entropy_increase, supporting only]
  BL[Baseline file changed] --> I6[unauthorized_modification]
  CAN[Canary touched] --> I7[canary_modification or canary_deletion]
  I1 & I2 & I3 & I4 & I5 & I6 & I7 --> SUM[Sum distinct weights, cap at 100]
  SUM --> SEV[Map to LOW, MEDIUM, HIGH, CRITICAL]
```

## Database relationships

```mermaid
erDiagram
  users ||--o{ user_sessions : has
  agents ||--o{ incidents : reports
  agents ||--o{ alerts : raises
  agents ||--o{ file_events : produces
  agents ||--o{ file_records : tracks
  incidents ||--o{ alerts : groups
  incidents ||--o{ file_events : evidences
  users { int id PK string username string role }
  user_sessions { string token_hash PK int user_id FK }
  agents { string id PK string hostname string status string token_hash }
  incidents { string id PK string agent_id FK string status string severity int risk_score }
  alerts { string id PK string incident_id FK string category int risk_score bool acknowledged }
  file_events { string id PK string incident_id FK string category string path }
  file_records { int id PK string agent_id FK string rel_path string integrity_state }
  analysis_jobs { int id PK string job_type string status }
  policies { int id PK string name int version }
  audit_logs { int id PK string action string prev_hash string hash }
```

`audit_logs` form a hash chain: each row's hash covers the previous row's hash, so editing or deleting a row is detectable.

## Deployment

```mermaid
flowchart LR
  subgraph Hosts[Each protected computer]
    AG[fileguard agent on host OS]
  end
  subgraph Server[Server or one lab machine, Docker Compose]
    FE[frontend, nginx, port 5173]
    BE[backend, port 8000]
    PG[(PostgreSQL, internal network only)]
    FE --> BE
    BE --> PG
  end
  AG -- HTTPS in LAN mode --> BE
  ADM[Administrator browser] --> FE
```

The agent normally runs on the host so it can see the host filesystem. A backend container cannot observe host files.
