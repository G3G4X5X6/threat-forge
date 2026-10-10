#!/usr/bin/env bash
# Build the image and prove the Postgres compose stack migrates and serves.
#
# Needs Docker and network access. Pair of scripts/verify-image.sh (SQLite).
#
#     scripts/verify-postgres.sh
set -euo pipefail

cd "$(dirname "$0")/.."

PROJECT="threat-forge-pg-verify"
export THREAT_FORGE_PORT="${THREAT_FORGE_PORT:-18081}"
export POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-verify-pg-password-not-for-prod}"
export THREAT_FORGE_ENCRYPTION_KEY="${THREAT_FORGE_ENCRYPTION_KEY:-$(openssl rand -base64 32 2>/dev/null || echo BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=)}"

COMPOSE=(docker compose -f docker-compose.prod.yml -p "$PROJECT")

cleanup() {
  "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> building and starting postgres + threat-forge on 127.0.0.1:${THREAT_FORGE_PORT}"
cleanup
"${COMPOSE[@]}" up -d --build --force-recreate

ready=0
for _ in $(seq 1 60); do
  if curl --fail --silent "http://127.0.0.1:${THREAT_FORGE_PORT}/api/v1/health" >/dev/null; then
    ready=1
    break
  fi
  sleep 2
done

if [ "$ready" != "1" ]; then
  "${COMPOSE[@]}" logs >&2 || true
  echo "postgres stack never answered /api/v1/health" >&2
  exit 1
fi

curl --fail --silent "http://127.0.0.1:${THREAT_FORGE_PORT}/" | grep -q '<div' || {
  echo "the embedded UI was not served" >&2
  exit 1
}

echo "==> postgres stack OK: migrated, served API and UI on :${THREAT_FORGE_PORT}"
