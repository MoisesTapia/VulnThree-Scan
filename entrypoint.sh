#!/bin/sh
set -e

VENV_BIN="/app/venv/bin"

# Security checks (OWASP A02)
if [ "$SECRET_KEY" = "change-me-in-production" ] || [ "$SECRET_KEY" = "change-this-to-a-random-64-char-hex-string-in-production" ]; then
    echo "WARNING: SECRET_KEY is set to a default value. Generate a secure one:"
    echo "  python -c \"import secrets; print(secrets.token_hex(32))\""
fi

if [ "$ADMIN_PASSWORD" = "Admin123!@#secure" ]; then
    echo "WARNING: Using default admin password. Change ADMIN_PASSWORD in .env for production."
fi

echo "Running database migrations..."
"$VENV_BIN/flask" db upgrade

echo "Seeding default admin user..."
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
