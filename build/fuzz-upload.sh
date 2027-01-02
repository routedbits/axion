#!/bin/sh
# Makes an alert of each report of fuzz.sh:
#   fuzz-upload.sh <directory with reports>
# Everybody can read its output, so that it never says which report or what is in it. It
# goes on after an error, and fails at the end if not all reports have arrived.
set -eu
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
api() { # <arguments of curl>...
	curl -fsS --retry 4 --retry-all-errors --max-time 60 -H "Authorization: Bearer $TOKEN" \
		-H "Accept: application/vnd.github+json" "$@"
}

# GitHub takes a report first and looks at it later.
processed() { # <id>
	for _ in $(seq 60); do
		case $(api "$SARIFS/$1" | jq -r .processing_status) in
		complete) return 0 ;;
		failed) echo "GitHub cannot read it" >&2; return 1 ;;
		esac
		sleep "${PAUSE:-5}"
	done
	echo "GitHub has not processed it in time" >&2
	return 1
}

# Somebody may have closed the alert because this was fixed, or it was another problem at
# the same place. An upload does not open it again.
reopen() { # <rule>
	page=1
	while :; do
		api "${SARIFS%/sarifs}/alerts?tool_name=Fuzzing&state=dismissed&per_page=100&page=$page" >"$WORK/alerts" || return 1
		numbers=$(jq -r --arg rule "$1" '.[] | select(.rule.id == $rule) | .number' "$WORK/alerts") || return 1
		for n in $numbers; do
			api -o /dev/null -X PATCH -d '{"state": "open"}' "${SARIFS%/sarifs}/alerts/$n" || return 1
			echo "An alert that was closed is open again"
		done
		[ -z "$numbers" ] && [ "$(jq length "$WORK/alerts")" = 100 ] || return 0
		page=$((page + 1))
	done
}

upload() { # <report>
	build/fuzz-report.sh "$1" >"$WORK/sarif" 2>/dev/null || { echo "cannot convert it" >&2; return 1; }
	gzip -c "$WORK/sarif" | base64 | tr -d '\n' >"$WORK/encoded"
	jq -n --rawfile sarif "$WORK/encoded" --arg commit "$GITHUB_SHA" --arg ref "$GITHUB_REF" \
		'{commit_sha: $commit, ref: $ref, sarif: $sarif}' >"$WORK/body" || return 1
	id=$(api -d @"$WORK/body" "$SARIFS") || return 1
	id=$(echo "$id" | jq -er .id) || return 1
	processed "$id" || return 1
	rule=$(jq -er '.runs[0].results[0].ruleId' "$WORK/sarif") || return 1
	reopen "$rule"
}

all=0 lost=0
for report in "$1"/*.txt; do
	[ -e "$report" ] || continue
	all=$((all + 1))
	upload "$report" || lost=$((lost + 1))
done
echo "$all reports, $lost lost"
[ "$lost" = 0 ] || { echo "Run \"make fuzz\" on a machine of your own to see what has failed."; exit 1; }
[ "$all" -gt 0 ] || { echo "No test has failed, but the step before this one."; exit 1; }
echo "See Security, Code scanning"
