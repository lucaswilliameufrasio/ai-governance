#!/usr/bin/env bash
# Disposable Muira for Tucano tests: its own network, PostgreSQL and random
# keys, bound to 127.0.0.1 only. Nothing is shared with other Muira setups.
#
#   MUIRA_IMAGE=muira-backend:tucano-local experiments/muira-local.sh up
#   experiments/muira-local.sh down
#
# Build the image from a Muira checkout first:
#   docker build -f Dockerfile.production -t muira-backend:tucano-local .
set -euo pipefail

name=${MUIRA_NAME:-tucano-muira}
image=${MUIRA_IMAGE:-muira-backend:tucano-local}
port=${MUIRA_PORT:-19898}

down() {
  docker rm -f "$name-api" "$name-db" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
}

up() {
  down
  docker network create "$name" >/dev/null
  db_password=$(openssl rand -hex 24)
  docker run -d --name "$name-db" --network "$name" \
    -e POSTGRES_USER=muira -e POSTGRES_DB=muira -e POSTGRES_PASSWORD="$db_password" \
    postgres:18-alpine >/dev/null
  for _ in $(seq 60); do
    docker exec "$name-db" pg_isready -U muira -h 127.0.0.1 >/dev/null 2>&1 && break
    sleep 1
  done

  env_file=$(mktemp)
  chmod 600 "$env_file"
  trap 'rm -f "$env_file"' RETURN
  cat >"$env_file" <<EOF
APP_ENV=development
HOST=0.0.0.0
PORT=9898
LOG_LEVEL=info
DATABASE_URL=postgres://muira:$db_password@$name-db:5432/muira
ISSUER=http://127.0.0.1:$port
FRONTEND_URL=http://localhost:5173
WEBAUTHN_RP_ID=localhost
WEBAUTHN_ORIGIN=http://localhost:5173
WEBAUTHN_RP_NAME=Muira (Tucano local)
ALLOWED_ORIGINS=http://localhost:5173
MASTER_KEYS=v1:$(openssl rand -base64 32)
CURRENT_KEY_VERSION=v1
COOKIE_KEY=$(openssl rand -base64 64 | tr -d '\n')
EMAIL_PROVIDER=smtp
SMTP_HOST=127.0.0.1
SMTP_PORT=1025
EOF
  docker run -d --name "$name-api" --network "$name" --env-file "$env_file" \
    -p "127.0.0.1:$port:9898" "$image" >/dev/null

  for _ in $(seq 60); do
    curl -fsS "http://127.0.0.1:$port/.well-known/openid-configuration" >/dev/null 2>&1 && break
    sleep 1
  done
  curl -fsS "http://127.0.0.1:$port/.well-known/openid-configuration" >/dev/null
  code=$(docker logs "$name-api" 2>&1 | sed -n 's/.*Código de setup[^:]*: *\([A-Za-z0-9_-]*\).*/\1/p' | tail -1)
  test -n "$code" || { echo "setup code not found in the Muira log" >&2; exit 1; }
  echo "export MUIRA_ISSUER=http://127.0.0.1:$port"
  echo "export MUIRA_SETUP_CODE=$code"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
