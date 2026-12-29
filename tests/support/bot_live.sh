#!/bin/sh
# Runs the bot probe on disposable Synapse and Tuwunel servers, without Docker or root. MATRIX_BOT_SERVERS selects
# one of them. Needs Linux on x86_64, unprivileged user namespaces, ip, curl, openssl, zstd and uv.
set -eu
if [ "${1-}" != --isolated ]; then
    probe=$(realpath "$1")
    self=$(realpath "$0")
    umask 077
    cache=$PWD/.zig-cache/bot-live
    mkdir -p "$cache"
    export UV_CACHE_DIR="$cache/uv-cache" UV_PYTHON_INSTALL_DIR="$cache/uv-python"
    # Also registers the accounts of Tuwunel.
    if [ ! -x "$cache/synapse/bin/register_new_matrix_user" ]; then
        uv venv -q --clear --python 3.13 "$cache/synapse"
        uv pip install -q --python "$cache/synapse/bin/python" --only-binary :all: --exclude-newer 2026-12-29 matrix-synapse==1.167.0
    fi
    if [ ! -x "$cache/tuwunel/tuwunel" ]; then
        mkdir -p "$cache/tuwunel"
        curl -fsSL -o "$cache/tuwunel/download.zst" \
            https://github.com/matrix-construct/tuwunel/releases/download/v2.1.1/v2.1.1-release-default-x86_64-v1-linux-gnu-tuwunel.zst
        echo "0e8ae951cd07d2badca4a09d5cd93149b6058aafdec3ae34cbb612ca31bd0ce5  $cache/tuwunel/download.zst" | sha256sum -c --quiet
        zstd -dqf --rm "$cache/tuwunel/download.zst" -o "$cache/tuwunel/tuwunel"
        chmod 700 "$cache/tuwunel/tuwunel"
    fi
    for server in ${MATRIX_BOT_SERVERS:-synapse tuwunel}; do
        # Only a loopback interface, so no server reaches or is reached by anything else. Its processes end with it.
        unshare --user --map-root-user --net --pid --fork --kill-child --mount-proc sh "$self" --isolated "$server" "$probe" "$cache"
    done
    exit
fi

server=$2 probe=$3 cache=$4
ip link set lo up
work=$(mktemp -d "$cache/run.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export TMPDIR="$work"
url=http://127.0.0.1:8008
openssl rand -hex 32 >"$work/secret"
case $server in
synapse)
    # The rate limits of the Docker setup, with SQLite in place of PostgreSQL.
    "$cache/synapse/bin/python" - "$(dirname "$0")/../../infra/synapse/homeserver.yaml" "$work" <<'PY'
import secrets, sys, yaml
template, work = sys.argv[1:]
with open(template) as file:
    config = yaml.safe_load(file)
with open(f"{work}/secret") as file:
    config["registration_shared_secret"] = file.read().strip()
config["macaroon_secret_key"] = secrets.token_hex(32)
config["signing_key_path"] = f"{work}/signing.key"
config["media_store_path"] = f"{work}/media"
config["listeners"][0]["bind_addresses"] = ["127.0.0.1"]
config["database"] = {"name": "sqlite3", "args": {"database": f"{work}/homeserver.db"}}
with open(f"{work}/homeserver.yaml", "x") as file:
    yaml.safe_dump(config, file)
PY
    (cd "$work" && exec "$cache/synapse/bin/python" -m synapse.app.homeserver -c homeserver.yaml --generate-keys) >"$work/server.log" 2>&1
    (cd "$work" && exec "$cache/synapse/bin/python" -m synapse.app.homeserver -c homeserver.yaml) >>"$work/server.log" 2>&1 &
    ;;
tuwunel)
    cat >"$work/tuwunel.toml" <<TOML
[global]
server_name = "matrix.test"
database_path = "$work/database"
[global.registration]
shared_secret_file = "$work/secret"
grant_admin_to_first_user = false
[global.http.listen]
address = "127.0.0.1"
port = 8008
[global.federation]
enable = false
[global.federation.keys]
trusted_servers = []
[global.logging]
filter = "warn"
TOML
    "$cache/tuwunel/tuwunel" -c "$work/tuwunel.toml" >"$work/server.log" 2>&1 &
    ;;
*) echo "Unknown server $server" >&2; exit 1 ;;
esac
curl -fsS --retry 60 --retry-delay 1 --retry-connrefused -o "$work/versions" "$url/_matrix/client/versions" 2>/dev/null || {
    echo "$server did not start" >&2
    exit 1
}
echo "registration_shared_secret: $(cat "$work/secret")" >"$work/register.yaml"
register() {
    "$cache/synapse/bin/register_new_matrix_user" --no-admin -u "$1" --password-file /dev/stdin -c "$work/register.yaml" "$url" >/dev/null
}
# Unexported variables plus the printf builtin keep the passwords out of argv, env and logs.
alice_password=$(openssl rand -hex 32)
printf '%s\n' "$alice_password" | register alice
bob_password=$(openssl rand -hex 32)
printf '%s\n' "$bob_password" | register bob
echo "Bot probe on $server"
printf '%s\n' "$alice_password" "$bob_password" | "$probe" "$url"
echo "Passed on $server"
