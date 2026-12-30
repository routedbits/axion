#!/bin/sh
# Pushes the tag of a finished release, and uploads its files to the releases
# of the GitHub repository. See "make publish".
set -eu
VERSION=${1:-}
fail() { echo "publish: $*" >&2; exit 1; }

[ -n "$VERSION" ] || fail "usage: make publish VERSION=1.2.3"
git rev-parse -q --verify "refs/tags/v$VERSION" >/dev/null || fail "there is no version $VERSION yet: make release VERSION=$VERSION"
command -v gh >/dev/null || fail "needs the GitHub command line, gh"
git remote get-url origin >/dev/null 2>&1 || fail "this repository has no remote \"origin\""
[ -s "out/axion-$VERSION.sha256" ] && [ -s "out/axion-$VERSION.md" ] || fail "the files of version $VERSION are not in out/"
cd out
sha256sum -c --quiet "axion-$VERSION.sha256" || fail "the files are not those of the release"
files=$(awk '{print $2}' "axion-$VERSION.sha256")

git push origin "refs/tags/v$VERSION"
# shellcheck disable=SC2086 # versions have no spaces
gh release create "v$VERSION" --verify-tag --title "axion $VERSION" --notes-file "axion-$VERSION.md" $files "axion-$VERSION.sha256"
