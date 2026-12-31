#!/bin/sh
# Downloads the source of BIRD to cache/bird.
set -eu
cd "$(dirname "$0")/../.."
. build/bird/source
file=cache/bird/bird-$VERSION.tar.gz
mkdir -p cache/bird
check() { echo "$SHA256  $1" | sha256sum -c >/dev/null 2>&1; }
check "$file" && exit
wget -q -O "$file.part" "$URL"
check "$file.part" || { echo "$URL: not the expected checksum" >&2; exit 1; }
mv "$file.part" "$file"
