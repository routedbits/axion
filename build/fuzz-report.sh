#!/bin/sh
# Turns a report of fuzz.sh into SARIF, for the code scanning of GitHub, which only shows
# it to people who may write to the repository:
#   fuzz-report.sh <report>
# An upload closes the other alerts of its category. So each problem has one of its own, and
# is the same alert every night: the place tells them apart, as the input is another one.
set -eu
test=$(basename "${1##*-}" .txt)
file=$(head -n 1 "$1")
text=$(mktemp)
trap 'rm -f "$text"' EXIT
cat "$1" >"$text"
# If the test was stopped because it did not end, its output is still a file of its own.
[ ! -e "$1.log" ] || { printf '\nIt did not end. Output:\n\n'; tail -c 20000 "$1.log"; } >>"$text"
if grep -q 'fuzz: one input takes longer than' "$text" || [ -e "$1.log" ]; then
	what="does not end" place=endless # stopped anywhere
else
	what=fails
	place=$(sed -n 's/^[[:space:]]*\(github\.com\/routedbits\/axion\/[^ ]*\)(.*/\1/p' "$text" | head -n 2)
	[ -n "$place" ] || place=$(grep -oE '[a-z0-9_]+_test\.go:[0-9]+' "$text" | head -n 1)
	[ -n "$place" ] || place=unknown
fi
id=$test-$(echo "$place" | sha256sum | cut -c 1-12)
seed=$(sed -n 's/.*failure while testing seed corpus entry: \([A-Za-z0-9_]*\/[^ ]*\).*/\1/p' "$text" | head -n 1)
# There is no input if the system has killed the test, such as for want of memory.
if grep -q '^Input, for the file ' "$text"; then
	how="To repeat it, write the input to the file that is named and run
go test -run $test ./$(dirname "$file")"
	input="The input is in the description of the rule."
elif [ -n "$seed" ]; then
	how="It fails with an input that is in the repository: $seed, which is a file in
testdata/fuzz or, as seed#0 and so on, a call of Add in the test. To repeat it, run
go test -run '^${seed%%/*}\$/^${seed#*/}\$' ./$(dirname "$file")"
	input="The input is in the repository, see the description of the rule."
else
	how="Go has not recorded the input. To look for it, run
go test -run '^\$' -fuzz '^$test\$' ./$(dirname "$file")"
	input="There is no input, but the output is in the description of the rule."
fi
line=$(grep -n "^func $test(" "$file" | cut -d: -f1)
jq -n --arg test "$test" --arg file "$file" --argjson line "$line" --arg id "$id" --arg what "$what" --arg how "$how" --arg input "$input" --rawfile report "$text" '
($how + "\n\n" + $report) as $text | {
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  version: "2.1.0",
  runs: [{
    tool: {driver: {name: "Fuzzing", rules: [{
      id: $id,
      shortDescription: {text: "\($test) \($what) with random input"},
      fullDescription: {text: "A parser of what strangers send has failed. Fix it without naming the problem in public before there is a release."},
      help: {text: $text, markdown: ("```\n" + $text + "\n```")},
      properties: {tags: ["security"], "security-severity": "7.5"}
    }]}},
    automationDetails: {id: "fuzz/\($id)/"},
    results: [{
      ruleId: $id,
      level: "error",
      message: {text: "\($test) \($what). \($input)"},
      locations: [{physicalLocation: {artifactLocation: {uri: $file}, region: {startLine: $line, startColumn: 1, endLine: $line, endColumn: 2}}}],
      partialFingerprints: {primaryLocationLineHash: $id}
    }]
  }]
}'
