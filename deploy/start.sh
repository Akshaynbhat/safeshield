#!/bin/sh
# Starts the API on Render's port.
#
# Administrator, made on every start so it survives the free plan's wiped database:
#   ADMIN_EMAIL + ADMIN_PASSWORD (both Render secrets): the account is created if missing and given the admin role.
#     An existing account keeps its password.
#   ADMIN_EMAIL alone: an account you signed up with is given the admin role.
set -e
# Bring back the saved database first (DB_SYNC_REPO + DB_SYNC_TOKEN; see deploy/db_sync.py).
python deploy/db_sync.py restore || echo "db_sync: restore failed; starting with the database on disk."
case "$TEXT_SCAM_CLASSIFIER" in true) export TEXT_SCAM_CLASSIFIER=on ;; false|"") export TEXT_SCAM_CLASSIFIER=off ;; esac
if [ -n "$ADMIN_EMAIL" ] && [ -n "$ADMIN_PASSWORD" ]; then
  python - <<'PY' || echo "ADMIN_EMAIL/ADMIN_PASSWORD: the administrator wasn't made (see the line above)."
import os
from backend.api.app.auth import AuthStore, seed_demo_admin
from backend.api.app.store import default_store
store = AuthStore(default_store().path)
print("Administrator", os.environ["ADMIN_EMAIL"], seed_demo_admin(store, os.environ["ADMIN_EMAIL"], os.environ["ADMIN_PASSWORD"]))
PY
elif [ -n "$ADMIN_EMAIL" ]; then
  python -m backend.api.app.auth grant-admin "$ADMIN_EMAIL" || echo "ADMIN_EMAIL: no account yet. Sign up, then restart."
fi
# The API and the database saver run side by side. On stop, the API stops first, then the saver makes a last save.
python deploy/db_sync.py watch &
SAVER=$!
python -m uvicorn backend.api.app.main:app --host 0.0.0.0 --port "${PORT:-8010}" --proxy-headers &
API=$!
trap 'kill -TERM "$API" 2>/dev/null; wait "$API"; kill -TERM "$SAVER" 2>/dev/null; wait "$SAVER"; exit 0' TERM INT
wait "$API"
