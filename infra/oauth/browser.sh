#!/bin/sh
# Plays the user in a browser: opens the authorization URL, signs in as alice with the password from
# stdin, agrees, and prints the URL that the application receives.
set -eu
IFS= read -r password
cookies=$MAS_CONFIG_DIR/cookies
: >"$cookies"
page=$MAS_CONFIG_DIR/page.html
browse() {
    curl -sSf --max-time 20 -b "$cookies" -c "$cookies" -o "$page" "$@"
}
csrf() {
    grep -o 'name="csrf" value="[^"]*"' "$page" | head -n 1 | cut -d '"' -f 4
}
login=$(browse -L -w '%{url_effective}' "$1")
consent=$(printf %s "$password" | browse -L -w '%{url_effective}' \
    --data-urlencode "csrf=$(csrf)" --data-urlencode username=alice --data-urlencode password@- "$login")
# The last redirect leads to the application, so it is not followed.
browse -w '%{redirect_url}' --data-urlencode "csrf=$(csrf)" "$consent"
