# API

| Route | Does |
|---|---|
| `GET /health` | Liveness |
| `POST /api/cases/analyze` | `text`, `url` or both, optional `search_web`. Returns the case |
| `GET /api/cases` | Saved cases. `limit`, `risk_level`, `q`, `kind` (`link`, `text`, `scam`) |
| `GET /api/cases/{id}` and `/export` | One saved case |
| `DELETE /api/cases/{id}` | Delete it |
| `GET /api/cases/{id}/explanation` | What each check did, found and can't show |
| `GET /api/cases/{id}/report` and `/report.pdf` | The report |
| `GET /api/overview` | Counts for the dashboard |
| `GET /api/replay/scenarios`, `POST /api/replay/{id}/start` | Offline synthetic demo |
| `/api/auth/me`, `signup`, `login`, `logout`, `DELETE /api/auth/account` | Optional accounts |

`search_web` is off by default: nothing about a submission leaves the server without it. The response shapes are in
`backend/api/app/models.py`. Environment settings are in `.env.example`.
