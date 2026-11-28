# Backend API

Run from the repository root, in the environment [SETUP.md](../../SETUP.md) builds:

```powershell
.venv312\Scripts\python -m uvicorn backend.api.app.main:app --port 8010 --reload
```

Keys in `.env` are read only with `--env-file .env`. Routes: [docs/API.md](../../docs/API.md).
