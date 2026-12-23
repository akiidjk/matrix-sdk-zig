#!/bin/sh
# Runs the OAuth probe against a disposable Synapse that delegates logins to Matrix Authentication Service.
set -eu
umask 077
probe=$(realpath "$1")
# Keeps the configuration of the last run, whose secrets are worthless once its containers are gone.
mkdir -p .zig-cache/oauth
config=$(realpath .zig-cache/oauth)
cd "$(dirname "$0")"
compose() {
    docker compose -f ../synapse/compose.yml -f compose.yml "$@"
}
trap 'compose down -v' EXIT
export COMPOSE_PROJECT_NAME="matrix-oauth-$(openssl rand -hex 8)"
export POSTGRES_PASSWORD="$(openssl rand -hex 32)"
export MAS_SECRET="$(openssl rand -hex 32)"
export MAS_USER="$(id -u):$(id -g)"
export MAS_CONFIG_DIR="$config"
# The public URL contains the port, so it must be known before the start. A port in use fails the start.
export MAS_PORT="$(shuf -i 20000-32000 -n 1)"
issuer="http://127.0.0.1:$MAS_PORT/"
cat >"$config/overrides.yaml" <<YAML
http:
  public_base: $issuer
  issuer: $issuer
database:
  uri: postgresql://synapse:$POSTGRES_PASSWORD@database/mas
matrix:
  homeserver: matrix.test
  endpoint: http://synapse:8008
  secret: $MAS_SECRET
YAML
compose run --rm --no-deps -T -e MAS_CONFIG= mas config generate >"$config/generated.yaml"
compose up -d --wait --wait-timeout 60 database
compose exec -T database createdb -U synapse mas
compose up -d --wait --wait-timeout 120
password=$(openssl rand -hex 32)
# Only this container sees the password in its arguments.
compose exec -T mas mas-cli manage register-user --yes --no-admin --password "$password" alice
printf '%s\n' "$password" | "$probe" "http://$(compose port synapse 8008)" "$PWD/browser.sh"
