#!/bin/sh
# Makes a website of the manual in docs, in out/site. Runs in the container of
# build/site/Dockerfile.
set -euo pipefail
WORK=$(mktemp -d)
cp -R build/site/book.toml build/site/theme "$WORK/"
cp -R docs "$WORK/src"
rm -f "$WORK/src/docs.go"
cp -R /typefaces "$WORK/src/"
cp build/site/SUMMARY.md build/site/index.md "$WORK/src/"
# Files that are not part of the manual are on GitHub.
sed -i 's|](\.\./|](https://github.com/routedbits/axion/blob/main/|g' "$WORK"/src/*.md
rm -rf out/site
mdbook build --dest-dir "$PWD/out/site" "$WORK" 2>&1 | tee "$WORK/log"
! grep -qE 'WARN|ERROR' "$WORK/log" || exit 1
chown -R "$(stat -c %u:%g build/site)" out/site
chown "$(stat -c %u:%g build/site)" out
