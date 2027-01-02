#!/bin/sh
# Writes the checksums of all files of a version. More of them may come later.
set -eu
cd "$(dirname "$0")/../out"
list=
# Not axion-$1*, which would match 1.2.3-4-gabcdef0 for 1.2.3 as well.
for f in "axion-$1".* "axion-$1-vm".* "axion-$1-container".* "axion-$1-sources".*; do
	case $f in *.sha256 | *'*') ;; *) list="$list $f" ;; esac
done
# shellcheck disable=SC2086 # versions have no spaces
sha256sum $list >"axion-$1.sha256"
