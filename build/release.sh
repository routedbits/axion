#!/bin/sh
# Makes a release: tests and builds everything as that version, and tags the
# commit once all of it has passed. Pushes nothing without PUBLISH=yes. See
# "make release".
set -eu
VERSION=${1:-}
NOTES=docs/releases.md
fail() { echo "release: $*" >&2; exit 1; }

echo "$VERSION" | grep -qxE '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' || fail "usage: make release VERSION=1.2.3"
[ -z "$(git status --porcelain)" ] || fail "there are changes that are not committed"
! git rev-parse -q --verify "refs/tags/v$VERSION" >/dev/null || fail "version $VERSION exists"
notes=$(awk -v v="$VERSION" '/^## /{on = $2 == v && $3 ~ /^\([0-9-]+\)$/; next} on' "$NOTES")
[ -n "$notes" ] || fail "$NOTES has no section \"## $VERSION (date)\""
[ -s keys/release.key ] || fail "keys/release.key is missing; a new key would make images that no router accepts"
case ${PUBLISH:-} in
yes) git remote get-url origin >/dev/null && gh auth status >/dev/null || fail "cannot publish: that needs a remote \"origin\" and a login with gh" ;;
"") ;;
*) fail "PUBLISH must be yes or empty" ;;
esac
commit=$(git rev-parse HEAD)

make lint audit test coverage
make container container-test "VERSION=$VERSION"
make image "VERSION=$VERSION"
make e2e
[ -z "${OLD:-}" ] || make e2e "OLD=$OLD" E2E="-run TestUpgradeFromOlder"

[ "$(git rev-parse HEAD)" = "$commit" ] && [ -z "$(git status --porcelain)" ] || fail "the source has changed meanwhile"

echo "$notes" >"out/axion-$VERSION.md"
build/checksums.sh "$VERSION"
cat "out/axion-$VERSION.sha256"

printf 'axion %s\n\n%s\n' "$VERSION" "$notes" | git tag -a --cleanup=whitespace -F - "v$VERSION"
echo "Version $VERSION is in out/axion-$VERSION*, and commit $(git rev-parse --short HEAD) has the tag v$VERSION."
[ -z "${PUBLISH:-}" ] || build/publish.sh "$VERSION"
