#!/bin/sh
set -e

VENV_BIN="/app/venv/bin"

echo "Running database migrations..."
"$VENV_BIN/flask" db upgrade

echo "Checking initial admin..."
"$VENV_BIN/flask" seed-admin

echo "Starting VulnThree web portal on port 8080..."
exec "$VENV_BIN/gunicorn" \
    --bind 0.0.0.0:8080 \
    --workers "${GUNICORN_WORKERS:-2}" \
    --timeout "${GUNICORN_TIMEOUT:-120}" \
    --graceful-timeout 30 \
    --access-logfile - \
    --error-logfile - \
    --log-level info \
    "web:create_app()"
