#!/usr/bin/env bash

# run-seeders.sh
# Usage:
#   DATABASE_URL="postgres://user:pass@host:5432/dbname" ./run-seeders.sh
#   OR export DATABASE_URL in .env and run script

set -euo pipefail
IFS=$'\n\t'

SEEDS_DIR="src/db/seeds"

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

if [ ! -d "$SEEDS_DIR" ]; then
  echo "ERROR: seeds directory does not exist: $SEEDS_DIR"
  exit 2
fi

shopt -s nullglob
seed_files=($(ls -1 "$SEEDS_DIR"/*.sql | sort))
if [ ${#seed_files[@]} -eq 0 ]; then
  echo "No seed files found in $SEEDS_DIR"
  exit 0
fi

echo "Running seed files from $SEEDS_DIR"
for file in "${seed_files[@]}"; do
  echo "--> applying $file"
  if command -v psql >/dev/null 2>&1; then
    PGPASSWORD="${PGPASSWORD:-}" psql "$DATABASE_URL" -f "$file"
  else
    echo "ERROR: psql command not found; install PostgreSQL client or update script for your DB."
    exit 3
  fi
  echo "<-- applied $file"
done

echo "All seed files applied successfully."
