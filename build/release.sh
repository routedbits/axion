#!/bin/sh
# Tests and builds everything as one version, into out/. It neither tags nor
# publishes: releases are made on GitHub, which runs this. See "make release".
set -eu
VERSION=${1:-}
PAGE=docs/releases.md
fail() { echo "release: $*" >&2; exit 1; }

echo "$VERSION" | grep -qxE '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.[1-9][0-9]*)?' || fail "the version must be like 1.2.3 or 1.2.3-rc.1"
[ -z "$(git status --porcelain)" ] || fail "there are changes that are not committed"
[ -s keys/release.key ] || fail "keys/release.key is missing; a new key would make images that no router accepts"
[ -z "${NOTES:-}" ] || [ -r "$NOTES" ] || fail "cannot read the notes in $NOTES"
commit=$(git rev-parse HEAD)

# First what depends on the servers of others.
make fetch-sources
make lint audit test coverage

# "help releases" shows the notes.
if [ -n "${NOTES:-}" ]; then
	trap 'git checkout -q -- "$PAGE"' EXIT
	trap 'exit 1' INT TERM
	{
		sed '/^## This version$/,$d' "$PAGE"
		printf '## Version %s\n\n' "$VERSION"
		tr -d '\r' <"$NOTES"
	} >"$PAGE.new"
	mv "$PAGE.new" "$PAGE"
fi
make container container-test topology-test "VERSION=$VERSION"
make image "VERSION=$VERSION"
make sources "VERSION=$VERSION"
make e2e
[ -z "${OLD:-}" ] || make e2e "OLD=$OLD" E2E="-run TestUpgradeFromOlder"

[ "$(git rev-parse HEAD)" = "$commit" ] && [ -z "$(git status --porcelain -- . ":!$PAGE")" ] || fail "the source has changed meanwhile"
build/checksums.sh "$VERSION"
cat "out/axion-$VERSION.sha256"
echo "Version $VERSION is in out/axion-$VERSION*"
