# REST API

Base path `/api/v1`. Sign in with `POST /login` (JSON `username`, `password`). The response
sets the session cookie and returns `csrf_token`; send it as `X-CSRF-Token` on every
`POST`, `PUT` and `PATCH`. The schema is at `GET /openapi.json` once signed in.

| Method and path | Minimum role |
|---|---|
| `GET /health` | none |
| `GET /me`, `POST /logout` | viewer |
| `GET /events`, `GET /events/{id}`, `GET /alerts`, `GET /stats` | viewer |
| `POST /alerts/{id}/ack` | analyst |
| `GET`, `PUT /settings` | admin |
| `GET`, `POST /users`, `PATCH /users/{id}` | admin |
| `GET /audit` | admin |

`/events` filters: `type`, `service`, `source`, `q`, `since`, `until` (ISO 8601, UTC if no
zone), `limit` (max 200), `offset`.
