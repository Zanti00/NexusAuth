#!/usr/bin/env bash

# drop-tables.sh
# Purpose: Completely destroys all tables in the public schema and recreates it.
# Usage:
#   ./drop-tables.sh

set -euo pipefail

# Load .env variables if present
if [ -f ".env" ]; then
  # shellcheck disable=SC1091
  source .env
fi

if [ -z "${DATABASE_URL:-}" ]; then
  echo "ERROR: DATABASE_URL is not set."
  exit 1
fi

echo "Destructive Action: Dropping all tables in the public schema..."

# A common and reliable way to drop all tables/views/types in Postgres
# is to drop the schema and recreate it.
SQL="DROP SCHEMA public CASCADE; CREATE SCHEMA public; GRANT ALL ON SCHEMA public TO public;"

if command -v psql >/dev/null 2>&1; then
  PGPASSWORD="${PGPASSWORD:-}" psql "$DATABASE_URL" -c "$SQL"
  echo "All tables dropped and public schema reset successfully."
else
  echo "ERROR: psql command not found."
  exit 3
fi
