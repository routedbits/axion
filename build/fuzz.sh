#!/bin/sh
# Feeds random input to everything that parses what strangers send, all of it, also
# after a failure:
#   fuzz.sh <time for each> [<directory for reports>]
# With a directory, the output goes to one file per failure there, and nobody sees here
# what has failed: it may be a vulnerability.
set -eu
TIME=$1 REPORTS=${2:-}
all=0 failed=0 names=
fuzz() { # <directory> <test>
	go test -run '^$' -fuzz "^$2\$" -fuzztime "$TIME" "./$1"
}
[ -z "$REPORTS" ] || mkdir -p "$REPORTS"
for file in $(grep -rl '^func Fuzz' internal | sort); do
	dir=$(dirname "$file")
	for t in $(sed -n 's/^func \(Fuzz[A-Za-z0-9]*\).*/\1/p' "$file"); do
		all=$((all + 1))
		if [ -z "$REPORTS" ]; then
			fuzz "$dir" "$t" || { failed=$((failed + 1)); names="$names\n  $t in $dir"; }
			continue
		fi
		# The report is there from the start, so that it is also found if the test never ends.
		report=$REPORTS/$(echo "$dir" | tr / _)-$t.txt
		printf '%s\n' "$file" >"$report"
		if fuzz "$dir" "$t" >"$report.log" 2>&1; then
			rm "$report" "$report.log"
			continue
		fi
		failed=$((failed + 1))
		{
			sed -n 's/^ *Failing input written to //p' "$report.log" | while read -r input; do
				printf '\nInput, for the file %s:\n\n' "$dir/$input"
				cat "$dir/$input"
				# Go does not show why a process has ended.
				if grep -q 'hung or terminated unexpectedly' "$report.log"; then
					printf '\nOutput with only this input:\n\n'
					go test -run "^$t\$/^$(basename "$input")\$" "./$dir" 2>&1 | head -c 10000
				fi
			done
			printf '\nOutput:\n\n'
			tail -c 20000 "$report.log"
		} >>"$report"
		rm "$report.log"
	done
done
echo "$all tests with random input, $failed failed"
# shellcheck disable=SC2059 # it has line breaks
[ -z "$names" ] || printf "Failed:$names\n"
[ "$all" -gt 0 ] && [ "$failed" = 0 ]
