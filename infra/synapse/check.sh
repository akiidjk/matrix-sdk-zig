#!/bin/sh
set -eu
probe=$(realpath "$1")
cd "$(dirname "$0")"
run_id=$(openssl rand -hex 8)
export COMPOSE_PROJECT_NAME="matrix-test-$run_id"
export POSTGRES_PASSWORD="$(openssl rand -hex 32)"
trap 'docker compose down -v' EXIT
docker compose up -d --wait --wait-timeout 120
address=$(docker compose port synapse 8008)
for user in alice bob; do
    openssl rand -hex 32 | docker compose exec -T synapse register_new_matrix_user \
        --no-admin -u "$user" --password-file /dev/stdin -c /data/homeserver.yaml http://127.0.0.1:8008
done
"$probe" "http://$address"
