#!/usr/bin/env bash
# Local DFIRe evaluation install (macOS / Linux, Docker Desktop).
# Uses the official release bundle with the bundled PostgreSQL, plain HTTP on
# http://localhost:8080. For evaluation only: 90 days without a licence.
#
#   ./scripts/local-dfire.sh          # install into ./dfire-local and start
#   cd dfire-local && docker compose down       # stop (keeps data)
#   cd dfire-local && docker compose down -v    # remove everything
set -euo pipefail

DIR="${1:-$(cd "$(dirname "$0")/.." && pwd)/dfire-local}"
VERSION="${DFIRE_VERSION:-$(curl -fsSL https://dfire.fi/dfire_current_version.txt)}"
ADMIN_USER="${DFIRE_ADMIN_USER:-admin}"
ADMIN_EMAIL="${DFIRE_ADMIN_EMAIL:-admin@localhost.test}"

docker info >/dev/null 2>&1 || { echo "Docker is not running. Start Docker Desktop first."; exit 1; }
[ -e "$DIR/.env" ] && { echo "$DIR/.env already exists; refusing to overwrite."; exit 1; }
mkdir -p "$DIR" && cd "$DIR"

echo "Downloading DFIRe $VERSION ..."
curl -fsSLO "https://dfire.fi/release/$VERSION/dfire-$VERSION.tar.gz"
curl -fsSLO "https://dfire.fi/release/$VERSION/SHA256SUMS"
expected=$(grep "  dfire-$VERSION.tar.gz\$" SHA256SUMS | cut -d' ' -f1)
actual=$(shasum -a 256 "dfire-$VERSION.tar.gz" | cut -d' ' -f1)
[ -n "$expected" ] && [ "$expected" = "$actual" ] || { echo "Checksum mismatch"; exit 1; }
tar -xzf "dfire-$VERSION.tar.gz"

ADMIN_PASSWORD="$(openssl rand -base64 18 | tr -d '/+=')"
cp .env-example .env
chmod 600 .env
set_env() {  # set_env KEY VALUE  (portable sed for macOS and Linux)
  local k="$1" v="$2"
  if grep -q "^$k=" .env; then
    sed -i.bak "s|^$k=.*|$k=$v|" .env && rm -f .env.bak
  else
    echo "$k=$v" >> .env
  fi
}
set_env COMPOSE_FILE "compose.yaml:compose.internal-db.yaml"
set_env FRONTEND_BIND "127.0.0.1:8080:80"
set_env POSTGRES_PASSWORD "$(openssl rand -hex 16)"
set_env SECRET_KEY "$(openssl rand -hex 32)"
set_env CREDENTIAL_ENCRYPTION_KEY "$(openssl rand -base64 32 | tr '+/' '-_')"
set_env ALLOWED_HOSTS "localhost,127.0.0.1"
set_env CORS_ALLOWED_ORIGINS "http://localhost:8080"
set_env CSRF_TRUSTED_ORIGINS "http://localhost:8080"
set_env TRUST_PROXY_HEADERS "false"
set_env AUTH_COOKIE_SECURE "False"
set_env DJANGO_SUPERUSER_USERNAME "$ADMIN_USER"
set_env DJANGO_SUPERUSER_EMAIL "$ADMIN_EMAIL"
set_env DJANGO_SUPERUSER_PASSWORD "$ADMIN_PASSWORD"
# The bundled-DB topology fills DATABASE_URL itself; keep the placeholder out of the way.
set_env DATABASE_URL "postgres://unused@db:5432/dfire"

docker compose config -q
docker compose pull
docker compose up -d --wait

cat <<EOF

DFIRe $VERSION is up: http://localhost:8080
  user:     $ADMIN_USER
  password: $ADMIN_PASSWORD   (also in $DIR/.env)

Next:
  1. Sign in, accept the licence agreement, enter the organization details.
  2. Create a service account and an API key for it (Settings -> API keys).
  3. API reference: http://localhost:8080/api/docs/   schema: /api/docs/schema/
  4. MCP endpoint:  http://localhost:8080/mcp/  (enable MCP in settings first)
EOF
