#!/bin/sh
# Starts the API on Render's port.
#
# Administrator, made on every start so it survives the free plan's wiped database:
#   ADMIN_EMAIL + ADMIN_PASSWORD (both Render secrets): the account is created if missing, given ADMIN_PASSWORD if it
#     holds another one (and signed out everywhere), and given the admin role. Nobody can sign up with ADMIN_EMAIL.
#   ADMIN_EMAIL alone is no longer enough (1 December 2026): whoever signed that address up first would have become the
#     administrator, as sign-up checks no mailbox. Set ADMIN_PASSWORD too.
set -e
# Bring back the saved database first (DB_SYNC_REPO + DB_SYNC_TOKEN; see deploy/db_sync.py).
python deploy/db_sync.py restore || echo "db_sync: restore failed; starting with the database on disk."
case "$TEXT_SCAM_CLASSIFIER" in true) export TEXT_SCAM_CLASSIFIER=on ;; false|"") export TEXT_SCAM_CLASSIFIER=off ;; esac
if [ -n "$ADMIN_EMAIL" ] && [ -n "$ADMIN_PASSWORD" ]; then
  python - <<'PY' || echo "ADMIN_EMAIL/ADMIN_PASSWORD: the administrator wasn't made (see the line above)."
import os
from backend.api.app.auth import AuthStore, ensure_admin
from backend.api.app.store import default_store
store = AuthStore(default_store().path)
print("Administrator", os.environ["ADMIN_EMAIL"], ensure_admin(store, os.environ["ADMIN_EMAIL"], os.environ["ADMIN_PASSWORD"]))
PY
elif [ -n "$ADMIN_EMAIL" ]; then
  echo "ADMIN_EMAIL is set without ADMIN_PASSWORD, so no administrator role was granted. Set ADMIN_PASSWORD too (docs/DEPLOY.md)."
fi
# The API and the database saver run side by side. On stop, the API stops first, then the saver makes a last save.
python deploy/db_sync.py watch &
SAVER=$!
python -m uvicorn backend.api.app.main:app --host 0.0.0.0 --port "${PORT:-8010}" --proxy-headers &
API=$!
trap 'kill -TERM "$API" 2>/dev/null; wait "$API"; kill -TERM "$SAVER" 2>/dev/null; wait "$SAVER"; exit 0' TERM INT
wait "$API"
