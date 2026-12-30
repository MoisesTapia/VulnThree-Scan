#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "Usage: sh scripts/check-commit-secrets.sh BASE_SHA" >&2
    exit 2
fi

base=$1
case "$base" in
    ''|*[!0-9a-f]*) echo "BASE_SHA must be a full lowercase Git commit hash." >&2; exit 2 ;;
esac
if [ "${#base}" -ne 40 ] && [ "${#base}" -ne 64 ]; then
    echo "BASE_SHA must be a full Git commit hash." >&2
    exit 2
fi
if ! command -v gitleaks >/dev/null 2>&1; then
    echo "gitleaks is required to scan commits." >&2
    exit 1
fi

case "$base" in
    *[!0]*)
        if ! git cat-file -e "$base^{commit}" || ! git merge-base --is-ancestor "$base" HEAD; then
            echo "BASE_SHA must exist and be an ancestor of HEAD; review the history before retrying." >&2
            exit 2
        fi
        range="$base..HEAD"
        ;;
    *) range="--all" ;;
esac

if gitleaks git --redact=100 --no-banner --log-opts="$range" . >/dev/null 2>&1; then
    echo "Commit secret scan passed."
else
    status=$?
    echo "Commit secret scan failed; inspect the range locally with redacted Gitleaks output." >&2
    exit "$status"
fi
