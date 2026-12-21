#!/bin/sh
set -eu
probe=$(realpath "$1")
messaging=$(realpath "$2")
rooms=$(realpath "$3")
media=$(realpath "$4")
relations=$(realpath "$5")
communities=$(realpath "$6")
advanced=$(realpath "$7")
cd "$(dirname "$0")"
run_id=$(openssl rand -hex 8)
export COMPOSE_PROJECT_NAME="matrix-test-$run_id"
export POSTGRES_PASSWORD="$(openssl rand -hex 32)"
trap 'docker compose down -v' EXIT
docker compose up -d --wait --wait-timeout 120
address=$(docker compose port synapse 8008)
register() {
    docker compose exec -T synapse register_new_matrix_user \
        --no-admin -u "$1" --password-file /dev/stdin -c /data/homeserver.yaml http://127.0.0.1:8008
}
# Unexported variables plus the printf builtin keep the passwords out of argv, env and logs.
alice_password=$(openssl rand -hex 32)
printf '%s\n' "$alice_password" | register alice
bob_password=$(openssl rand -hex 32)
printf '%s\n' "$bob_password" | register bob
printf '%s\n' "$alice_password" | "$probe" "http://$address"
printf '%s\n' "$alice_password" "$bob_password" | "$messaging" "http://$address"
printf '%s\n' "$alice_password" "$bob_password" | "$rooms" "http://$address"
printf '%s\n' "$alice_password" "$bob_password" | "$media" "http://$address"
printf '%s\n' "$alice_password" "$bob_password" | "$relations" "http://$address"
printf '%s\n' "$alice_password" "$bob_password" | "$communities" "http://$address"
printf '%s\n' "$alice_password" "$bob_password" | "$advanced" "http://$address"
