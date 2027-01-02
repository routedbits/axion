#!/bin/sh
# Packs what "make sources" has downloaded into out/axion-<version>-sources.tar:
#   sources.sh <version> <version of Go>...
# Runs in a container.
set -eu
VERSION=$1
shift
[ $# -gt 0 ] || { echo "sources: no version of Go" >&2; exit 1; }
NAME=axion-$VERSION-sources
WORK=$(mktemp -d) # vanishes with the container
TO=$WORK/$NAME
mkdir -p "$TO/alpine" out
tar tzf cache/axion.tar.gz "axion-$VERSION/LICENSE" >/dev/null
cp cache/axion.tar.gz "$TO/axion-$VERSION.tar.gz"
go mod vendor -o "$TO/go-modules"
for go; do cp "cache/go/$go-src.tar.gz" "$TO/"; done
while read -r d; do cp -r "cache/sources/$d" "$TO/alpine/"; done <cache/sources/list
# What we compile ourselves is the file that Alpine uses, too.
(
	. build/bird/source
	echo "$SHA256  $(echo "$TO"/alpine/bird-*/"bird-$VERSION.tar.gz")" | sha256sum -c >/dev/null
)
cat >"$TO/README" <<END
The source of axion and of the software of others in its images.

axion-*.tar.gz  axion itself, the scripts that build the images, and in build/bird
                our patches for BIRD. docs/maintenance.md explains how to build.
go*-src.tar.gz  The standard library and the runtime of Go, which are in the program
                "axion", and the compiler: $*. Also at https://go.dev/dl
go-modules      The other Go libraries in the program "axion".
alpine          The packages of Alpine in the images, or that parts of them are
                made with. Each directory has the source from the authors, and the
                patches and the recipe (APKBUILD) of Alpine for "abuild".

The firmware for network cards (linux-firmware) is missing: its makers do not give
away the source, and allow to pass it on without.
END
tar cf "out/$NAME.tar" -C "$WORK" "$NAME"
chown "$(stat -c %u:%g Makefile)" out "out/$NAME.tar"
ls -l "out/$NAME.tar"
