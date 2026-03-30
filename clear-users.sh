#!/usr/bin/env bash

# clear-users.sh
# Purpose: Deeply wipes the users table and all dependent records (tokens, etc.)
# Usage:
#   ./clear-users.sh

set -euo pipefail

# Load .env variables if present
if [ -f ".env" ]; then
  # shellcheck disable=SC1091
  source .env
fi

if [ -z "${DATABASE_URL:-}" ]; then
  echo "ERROR: DATABASE_URL is not set. Ensure .env exists or export it manually."
  exit 1
fi

echo "Connecting to database to clear user data..."

# Using TRUNCATE with CASCADE to ensure all dependent tables (like refresh_tokens) are also cleared.
# RESTART IDENTITY resets any SERIAL sequences (though we use UUIDs here, it's good practice).
SQL="TRUNCATE users CASCADE;"

if command -v psql >/dev/null 2>&1; then
  PGPASSWORD="${PGPASSWORD:-}" psql "$DATABASE_URL" -c "$SQL"
  echo "Successfully cleared all user records and dependent data."
else
  echo "ERROR: psql command not found. Please install the PostgreSQL client."
  exit 3
fi
