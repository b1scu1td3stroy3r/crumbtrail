#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
SCOPE="${1:-scopes/active.scope}"
[ -f .env ] && set -a && . ./.env && set +a
if [ ! -f "$SCOPE" ] || ! grep -qvE '^[[:space:]]*(#.*)?$' "$SCOPE"; then
  echo "crumbtrail: no targets in $SCOPE yet — skipping."; exit 0
fi
. .venv/bin/activate
exec python -m crumbtrail --scope "$SCOPE" --active --watch --no-colour
