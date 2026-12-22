#!/usr/bin/env bash
# Line coverage of the offline suites, crypto included, with kcov in a container without network: infra/coverage.sh
# kcov only sees functions that were compiled. The HTML report is .zig-cache/coverage/report/index.html.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD out=$PWD/.zig-cache/coverage
image=kcov/kcov@sha256:1d45a45c3ed4b3e5ed58b5014af00d59c6c6d500f268e0beccd3f65341f662bb
rm -rf "$out" && mkdir -p "$out/runs"

# A fresh cache directory holds the binaries of this source and nothing older. The native Debug backend lacks usable line tables.
zig build test -Dcrypto=true -Dllvm=true --cache-dir "$out/cache"
# Crypto tests find their library beside the copies named test-crypto*.
for bin in "$out"/cache/o/*/test "$out"/cache/o/*/test-crypto*; do
    [ -x "$bin" ] || continue
    if [ "${bin##*/}" = test ] && ldd "$bin" 2>/dev/null | grep -q matrix_crypto; then continue; fi
    echo "$bin"
done >"$out/binaries"

# Tests write below the working directory. kcov needs ptrace. The host certificates serve the test that loads root certificates.
docker run --rm --network none --cap-add SYS_PTRACE --security-opt seccomp=unconfined \
    --user "$(id -u):$(id -g)" --env HOME=/tmp --workdir "$out" \
    --volume "$root:$root:ro" --volume "$out:$out" --volume /etc/ssl:/etc/ssl:ro --volume /etc/ca-certificates:/etc/ca-certificates:ro \
    --entrypoint sh "$image" -euc '
        xargs -P 8 -I{} sh -c "kcov --include-path=$1/src,$1/crypto,$1/sqlite \"$2/runs/\$(echo {} | tr / _)\" {} >\"$2/runs/\$(echo {} | tr / _).log\" 2>&1 || { tail -n 20 \"$2/runs/\$(echo {} | tr / _).log\"; exit 1; }" <"$2/binaries"
        kcov --merge "$2/report" "$2"/runs/*/ >/dev/null
    ' sh "$root" "$out"

jq -r '.files | sort_by(.percent_covered | tonumber)[] | "\(.percent_covered)%  \(.covered_lines)/\(.total_lines)  \(.file)"' "$out"/report/kcov-merged/coverage.json
jq -r '"total \(.percent_covered)%  \(.covered_lines)/\(.total_lines)"' "$out"/report/kcov-merged/coverage.json
