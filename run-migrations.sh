#!/usr/bin/env bash

# run-migrations.sh
# Usage:
#  DATABASE_URL=postgresql://auth_user:auth_pass@localhost:5432/auth_db ./run-migrations.sh
#   OR export DATABASE_URL and run script

set -euo pipefail
IFS=$'\n\t'

MIGRATIONS_DIR="src/db/migrations"

# Load .env variables if present
if [ -f ".env" ]; then
  # shellcheck disable=SC1091
  source .env
fi

if [ -z "${DATABASE_URL:-}" ]; then
  echo "ERROR: DATABASE_URL is not set. Set it to your DB connection string and retry."
  echo "Hint: .env should contain DATABASE_URL='postgres://user:pass@host:port/dbname'"
  exit 1
fi

if [ ! -d "$MIGRATIONS_DIR" ]; then
  echo "ERROR: migrations directory does not exist: $MIGRATIONS_DIR"
  exit 2
fi

shopt -s nullglob
migration_files=($(ls -1 "$MIGRATIONS_DIR"/*.sql | sort))
if [ ${#migration_files[@]} -eq 0 ]; then
  echo "No migration files found in $MIGRATIONS_DIR"
  exit 0
fi

echo "Running migrations from $MIGRATIONS_DIR"
for file in "${migration_files[@]}"; do
  echo "--> applying $file"
  # For PostgreSQL
  if command -v psql >/dev/null 2>&1; then
    PGPASSWORD="${PGPASSWORD:-}" psql "$DATABASE_URL" -f "$file"
  else
    echo "ERROR: psql command not found; install PostgreSQL client or update script for your DB."
    exit 3
  fi
  echo "<-- applied $file"
done

echo "All migrations applied successfully (or already applied as zero-delta)."
