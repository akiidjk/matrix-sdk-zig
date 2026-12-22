#!/bin/sh
# Runs the soak probe against a disposable homeserver that is paused and restarted in turn.
# SOAK_MINUTES sets the duration (default: 24 hours), SOAK_FAULT_SECONDS the time between outages.
set -eu
probe=$(realpath "$1")
minutes=${SOAK_MINUTES:-1440}
interval=${SOAK_FAULT_SECONDS:-1200}
# On disk, because /tmp is often held in memory.
mkdir -p .zig-cache/soak
work=$(mktemp -d "$PWD/.zig-cache/soak/run.XXXXXX")
cd "$(dirname "$0")"
export COMPOSE_PROJECT_NAME="matrix-soak-$(openssl rand -hex 8)"
export POSTGRES_PASSWORD="$(openssl rand -hex 32)"
# A fixed port survives a restart of the container. A port in use fails the start.
export SYNAPSE_PORT="$(shuf -i 20000-32000 -n 1)"
faults=
cleanup() {
    # A second signal, as systemd sends, must not interrupt the removal of the containers.
    trap '' INT TERM
    [ -z "$faults" ] || kill "$faults" 2>/dev/null || true
    docker compose unpause synapse >/dev/null 2>&1 || true
    docker compose down -v
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker compose up -d --wait --wait-timeout 120
register() {
    docker compose exec -T synapse register_new_matrix_user \
        --no-admin -u "$1" --password-file /dev/stdin -c /data/homeserver.yaml http://127.0.0.1:8008
}
# Unexported variables plus the printf builtin keep the passwords out of argv, env and logs.
alice_password=$(openssl rand -hex 32)
printf '%s\n' "$alice_password" | register alice
bob_password=$(openssl rand -hex 32)
printf '%s\n' "$bob_password" | register bob
(
    # A pause leaves requests hanging, and a restart breaks connections.
    while sleep "$interval"; do
        echo "outage: pause"
        docker compose pause synapse
        sleep 25
        docker compose unpause synapse
        sleep "$interval"
        echo "outage: restart"
        docker compose restart synapse
    done
) >"$work/outages.log" 2>&1 &
faults=$!
echo "Databases and outages.log: $work"
printf '%s\n' "$alice_password" "$bob_password" | "$probe" "http://127.0.0.1:$SYNAPSE_PORT" "$work" "$minutes"
echo "Soak passed: $(grep -c '^outage' "$work/outages.log" || true) outages"
# Kept after a failure, for diagnosis.
rm -r "$work"
