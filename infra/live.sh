#!/bin/sh
# Runs the probes against a real server. MATRIX_LIVE_PASSWORDS names a file with the passwords of the two
# accounts, one per line. The probes create rooms and replace the cross-signing identity of the accounts.
# MATRIX_LIVE_PROBES selects probes by a shell pattern, for example '*media'.
set -eu
passwords=${MATRIX_LIVE_PASSWORDS:?name a file with the two passwords, one per line}
only=${MATRIX_LIVE_PROBES:-*}
# Synapse and Tuwunel allow an account five password logins, then one every 333 seconds by default.
# Set this to 0 if the server has no such limit.
pause=${MATRIX_LIVE_PAUSE:-340}
guard=$1
shift
base_url=$("$guard" check <"$passwords")
cleanup() {
    sleep "$pause"
    "$guard" clean <"$passwords" || echo "Cleanup failed: the accounts may still be in rooms." >&2
}
trap cleanup EXIT
passed=
failed=
for probe in "$@"; do
    name=$(basename "$probe")
    # shellcheck disable=SC2254 # A pattern on purpose.
    case $name in $only) ;; *) continue ;; esac
    sleep "$pause"
    if "$probe" "${base_url%/}" <"$passwords"; then
        echo "pass $name"
        passed="$passed $name"
    else
        echo "FAIL $name"
        failed="$failed $name"
    fi
done
echo "Passed:${passed:- none}"
[ -z "$failed" ] || { echo "Failed:$failed" >&2; exit 1; }
[ -n "$passed" ] || { echo "No probe matches $only" >&2; exit 1; }
