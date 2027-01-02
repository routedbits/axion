#!/bin/sh
# Moves base images that are pinned by digest to what their tag means now:
#   update.sh [<file>...]
set -eu
FILES=${*:-"Makefile build/image/Dockerfile build/test/Dockerfile build/e2e/Dockerfile build/container/Dockerfile build/bird/Dockerfile build/site/Dockerfile"}
# shellcheck disable=SC2086
grep -ohE '[a-z][a-z/-]*:[a-z0-9.-]+@sha256:[0-9a-f]{64}' $FILES | sort -u | while read -r pinned; do
	tag=${pinned%@*}
	digest=$(docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "$tag")
	case $digest in sha256:*) ;; *) echo "no digest for $tag" >&2; exit 1 ;; esac
	[ "$pinned" != "$tag@$digest" ] || continue
	echo "$tag is now $digest"
	sed -i "s|$pinned|$tag@$digest|" $FILES
done
