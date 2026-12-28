#!/usr/bin/env bash
# Mutates every fuzz test in turn: infra/fuzz.sh [runs per test] [parallel tests] [name filter]
# Zig exits with 0 even when a fuzz test crashes, so the report decides. Logs and crash inputs stay in .zig-cache/fuzz.
set -euo pipefail
cd "$(dirname "$0")/.."
export RUNS=${1:-100000} OUT=$PWD/.zig-cache/fuzz
mkdir -p "$OUT"

campaign() {
    local dir="$OUT/${1// /-}" status=ok
    rm -rf "$dir" && mkdir "$dir"
    # Each campaign gets its own cache directory, because Zig saves every crash input under the same name.
    zig build fuzz -Doptimize=ReleaseSafe --fuzz="$RUNS" -Dfuzz-filter="$1" --cache-dir "$dir/cache" >"$dir/log" 2>&1 </dev/null || status=FAILED
    grep -q "FUZZING REPORT" "$dir/log" && ! grep -Eq "run test failure|input saved|panic:" "$dir/log" || status=FAILED
    echo "$status  $1  $(grep -E '^(Runs|Unique runs|Coverage)' "$dir/log" | tr '\n' ' ')"
    [ "$status" = ok ]
}
export -f campaign

grep -rhoP 'test "\Kfuzz [^"]+' src bot | grep -F -- "${3:-fuzz}" | xargs -d '\n' -P "${2:-4}" -I{} bash -c 'campaign "$1"' _ {}
