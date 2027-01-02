#!/bin/sh
# Tells which tests a pull request needs, from the names of changed files on the
# standard input: "docs" if only documentation has changed, "all" if the images or
# the tests of them have, or "some". Without input, nobody knows: "all".
set -eu
result=
while read -r file; do
	case $file in
	build/image/* | build/bird/* | build/packages* | build/modules* | build/changes.sh | build/install-packages.sh | build/e2e/* | test/e2e/* | Makefile | .github/workflows/* | go.mod | go.sum) result=all && break ;;
	docs/containerlab.md) result=some ;; # "make lab-test" runs its commands
	*.md | *.svg | LICENSE) result=${result:-docs} ;;
	*) result=some ;;
	esac
done
echo "${result:-all}"
