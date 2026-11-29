#!/bin/sh
# Starts the API on Render's port. If ADMIN_EMAIL is set and that account exists, it is made an administrator:
# sign up in the dashboard first, then restart the service. No password is ever set from here.
set -e
case "$TEXT_SCAM_CLASSIFIER" in true) export TEXT_SCAM_CLASSIFIER=on ;; false|"") export TEXT_SCAM_CLASSIFIER=off ;; esac
if [ -n "$ADMIN_EMAIL" ]; then
  python -m backend.api.app.auth grant-admin "$ADMIN_EMAIL" || echo "ADMIN_EMAIL: no account yet. Sign up, then restart."
fi
exec python -m uvicorn backend.api.app.main:app --host 0.0.0.0 --port "${PORT:-8010}" --proxy-headers
