#!/bin/sh
# Writes a summary of coverage.out in Markdown, for pull requests.
# usage: coverage-report.sh <limit in percent> [<file with names of changed files>]
set -eu
awk -v limit="$1" -v changed="${2:-/dev/null}" '
BEGIN { while ((getline f < changed) > 0) wanted[f] = 1 }
FNR == 1 { next } # mode
{
	# Each package that is tested reports all blocks, covered or not.
	if (!($1 in size)) size[$1] = $2
	if ($3 > 0) hit[$1] = 1
}
END {
	for (b in size) {
		f = b; sub(/:[^:]*$/, "", f); sub(/^github.com\/[^\/]*\/[^\/]*\//, "", f)
		all[f] += size[b]; total += size[b]
		if (b in hit) { ok[f] += size[b]; good += size[b] }
	}
	if (total == 0) { print "no coverage data" >"/dev/stderr"; exit 1 }
	p = 100 * good / total
	printf "**Coverage: %.1f %%** of statements, %s the limit of %d %%.\n", p, p < limit ? "below" : "above", limit
	n = 0
	for (f in wanted) if (f in all) names[++n] = f
	if (n == 0) exit
	for (i = 2; i <= n; i++) for (j = i; j > 1 && names[j] < names[j-1]; j--) { t = names[j]; names[j] = names[j-1]; names[j-1] = t }
	print "\n| Changed file | Covered | Statements without a test |\n|---|---:|---:|"
	for (i = 1; i <= n; i++) { f = names[i]; printf "| `%s` | %.1f %% | %d |\n", f, 100 * ok[f] / all[f], all[f] - ok[f] }
}' coverage.out
