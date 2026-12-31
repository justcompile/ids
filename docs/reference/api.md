# HTTP API

| Endpoint | |
|---|---|
| `GET /` | Dashboard (`?theme=light\|dark`, `?live=0` for a static snapshot) |
| `GET /api/alerts?limit=&severity=&source=&kind=&sensor=&q=` | Newest alerts first; `severity` is a minimum |
| `GET /api/alerts/{id}` | One alert |
| `GET /api/stats?…same filters…` | Counts, 60-minute timeline, top rules and sources, sensors |
| `GET /api/stream` | Server-Sent Events: `alert` events, plus `lagged` if the client fell behind |
| `POST /api/ingest` | Body `{sensor, role, alerts: [...], stats}` (name up to 128 characters, role 32, stats 64 KB); `Authorization: Bearer <token>` when a token is configured. The collector remembers 1024 sensors, dropping the one heard from least recently |
| `POST /api/rules/reload` | Reload rules and suppressions (a collector's, for what is sent to it); needs a configured token. `422` with the reason if they don't load |
| `GET /healthz` | Liveness check |
