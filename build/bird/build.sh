#!/bin/sh
# Compiles BIRD as Alpine does, with the patches next to this file:
#   build.sh <directory with the source> <program to write>
set -eu
DIR=$(dirname "$0")
. "$DIR/source"
# Fixes in a newer package of Alpine must not get lost.
locked=$(awk '!/^#/ && $3 == "bird" { print $4 }' "$DIR/../packages.lock" | sort -u)
[ "$locked" = "$PACKAGE" ] || {
	echo "Alpine has BIRD ${locked:-in no version}, but build/bird is for $PACKAGE: see \"BIRD\" in docs/maintenance.md" >&2
	exit 1
}
echo "$SHA256  $1/bird-$VERSION.tar.gz" | sha256sum -c >/dev/null
work=$(mktemp -d)
tar xzf "$1/bird-$VERSION.tar.gz" -C "$work"
cd "$work/bird-$VERSION"
for p in "$DIR"/*.patch; do patch -p1 -F0 <"$p"; done
# What abuild sets.
export CFLAGS="-Os -fstack-clash-protection -Wformat -Werror=format-security -fno-plt"
export LDFLAGS="-Wl,--as-needed,-O1,--sort-common -Wl,-z,pack-relative-relocs"
./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --runstatedir=/run --enable-libssh >/dev/null
make -j"$(nproc)" bird >/dev/null
strip bird
install -m 755 bird "$2"
