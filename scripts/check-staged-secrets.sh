#!/bin/sh
set -eu

if ! command -v gitleaks >/dev/null 2>&1; then
    echo "gitleaks is required to scan staged changes." >&2
    exit 1
fi

gitleaks git --staged --redact=100 --no-banner .
