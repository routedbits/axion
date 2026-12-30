#!/bin/sh
# Installs locked packages from the cache, never from the network:
#   install-packages.sh "<set>..." <option of apk add>...
set -eu
DIR=$(dirname "$0")
CACHE=${CACHE:-$DIR/../cache/apk}
sets=$1; shift
list=$(awk -v sets=" $sets " '!/^#/ && index(sets, " " $1 " ") { print $6 "  " $3 "-" $4 ".apk" }' "$DIR/packages.lock" | sort -u)
[ -n "$list" ] || { echo "no packages in: $sets" >&2; exit 1; }
cd "$CACHE"
echo "$list" | sha256sum -c >/dev/null
# shellcheck disable=SC2046
apk add -q --no-network --no-cache "$@" $(echo "$list" | sed 's|^[^ ]*  |./|')
