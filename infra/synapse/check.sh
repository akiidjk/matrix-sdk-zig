#!/bin/sh
set -eu
probe=$(realpath "$1")
cd "$(dirname "$0")"
run_id=$(openssl rand -hex 8)
export COMPOSE_PROJECT_NAME="matrix-test-$run_id"
export POSTGRES_PASSWORD="$(openssl rand -hex 32)"
body=$(mktemp)
trap 'rm -f "$body"; docker compose down -v' EXIT
docker compose up -d --wait --wait-timeout 120
address=$(docker compose port synapse 8008)
curl --fail --silent --show-error --max-time 10 "http://$address/_matrix/client/versions" |
    python3 -c 'import json, sys; sys.exit(0 if json.load(sys.stdin)["versions"] else 1)'
for user in alice bob; do
    openssl rand -hex 32 | docker compose exec -T synapse register_new_matrix_user \
        --no-admin -u "$user" --password-file /dev/stdin -c /data/homeserver.yaml http://127.0.0.1:8008
done
status=$(curl --silent --show-error --max-time 10 -o "$body" -w '%{http_code}' \
    "http://$address/_matrix/client/v3/account/whoami")
test "$status" = 401
"$probe" < "$body"
