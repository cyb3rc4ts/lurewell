# Architecture

## Trust zones

```mermaid
flowchart LR
  A((Internet)) --> S
  subgraph edge["Untrusted zone"]
    S["sensor: SSH, HTTP, HTTPS\nno DB credentials, no egress"]
  end
  S -->|append-only JSONL| V[(spool volume)]
  subgraph mgmt["Trusted zone (never public)"]
    I[ingester + detection] --> P[(PostgreSQL)]
    API[FastAPI + dashboard] --> P
  end
  V --> I
  O((Operator)) -->|VPN or SSH tunnel| API
```

The sensor is the only component attackers can reach, and it is assumed to be the first
to fall. It therefore never connects to the database or any other service. It writes
events to a volume; the ingester treats those lines as hostile input.

## Decisions

| Decision | Choice | Reason |
|---|---|---|
| SSH protocol | AsyncSSH | Writing SSH cryptography ourselves would be unsafe. Authentication always fails. |
| HTTP emulator | Small `asyncio` parser | Full control of limits and banners; no web framework exposed to attackers. |
| Sensor to storage | File spool | No outbound connection, survives database outages, bounded disk use. |
| Detection | In the ingester | Sees all sensors; a compromised sensor cannot alter rules. |
| Storage | SQLAlchemy 2 async, Alembic, PostgreSQL | SQLite only for unit tests. |
| Dashboard | Jinja2 and a little vanilla JavaScript | No Node build chain; strict Content-Security-Policy. |
| Passwords of operators | Argon2id | Memory-hard. |
| Sessions | Server-side, `HttpOnly`, `Secure`, `SameSite=Strict`, CSRF token | Revocable. |
| Roles | `viewer`, `analyst`, `admin` | Least privilege; all changes audited. |

## Target repository tree

Entries marked `*` exist now. The number is the phase that delivers the rest.

```text
lurewell/
├── README.md *  LICENSE *  SECURITY.md *  pyproject.toml *
├── .env.example *  .gitignore *
├── CONTRIBUTING.md 10  CODE_OF_CONDUCT.md 10  CHANGELOG.md 10
├── Dockerfile 9  docker-compose.yml 9  .dockerignore 9
├── .github/workflows/ci.yml *
├── src/lurewell/
│   ├── core/            config *, events *, spool *, limits *
│   ├── emulators/       ssh *, http *
│   ├── sensor.py        *
│   ├── detection/       4: engine, rules, rules.yaml
│   ├── ingest/          4: spool reader, normaliser
│   ├── db/              5: models, repository, retention, migrations/
│   ├── api/             5: app, routes, schemas
│   ├── auth/            6: passwords, sessions, rbac, audit
│   └── dashboard/       6: routes, templates/, static/
├── tests/               *  (unit, integration from 5)
├── deploy/              9: firewall rules, hardening profiles
├── docs/                architecture *, threat-model *; operations, API, privacy 10
└── examples/            10
```
