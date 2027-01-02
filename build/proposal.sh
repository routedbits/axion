#!/bin/sh
# Checks what "make update-packages" has written elsewhere, and says what is new in
# it, as the text of a pull request:
#   proposal.sh <directory with packages.lock and Makefile>
# The files may come from where unknown packages ran. So nothing of them is run, and
# whatever "make update-packages" would not change is an error.
set -eu
export LC_ALL=C
cd "$(dirname "$0")/.."
new=$1/packages.lock
fail() { echo "unexpected change: $1" >&2; exit 1; }

for f in "$new" "$1/Makefile"; do
	if [ -L "$f" ] || [ ! -f "$f" ]; then fail "${f##*/} is not a file"; fi
	[ "$(wc -c <"$f")" -le 1000000 ] || fail "${f##*/} is too large"
	[ "$(tr -d '\t\n -~' <"$f" | wc -c)" -eq 0 ] || fail "${f##*/} has unusual characters"
done
digest='@sha256:[0-9a-f]{64}'
# The text without digests, and the lines that have one.
without() { sed -E "s/$digest/@digest/g" "$1" && grep -noE "$digest" "$1" | cut -d: -f1; }
[ "$(without "$1/Makefile" | sha256sum)" = "$(without Makefile | sha256sum)" ] ||
	fail "more than digests in the Makefile"
[ "$(head -n 3 "$new")" = "$(head -n 3 build/packages.lock)" ] || fail "the first lines of packages.lock"
line='^[a-z0-9-]+ (main|community) [a-zA-Z0-9._+-]+ [a-z0-9._+-]+ [a-zA-Z0-9._+-]+ [0-9a-f]{64} [a-zA-Z0-9 .()/+_-]+$'
bad=$(sed 1,3d "$new" | grep -nvE "$line" | head -n 1)
if [ -n "$bad" ]; then
	name=$(echo "$bad" | cut -d' ' -f3 | grep -xE '[a-zA-Z0-9._+-]{1,80}' || :)
	fail "line $((${bad%%:*} + 3)) of packages.lock${name:+, package $name}"
fi
[ "$(tail -c 1 "$new" | wc -l)" -eq 1 ] || fail "the end of packages.lock"
# The text below has one line for a package, so it must be the same in all sets.
sets=$(sed -n 's/^\([a-z0-9-]*\):.*/\1/p' build/packages.txt | tr '\n' ' ')
bad=$(awk -v sets="$sets" '
	BEGIN { split(sets, list, " "); for (i in list) known[list[i]] = 1 }
	/^#/ { next }
	{
		package = $0
		sub(/^[^ ]+ /, "", package)
		if (!($1 in known)) problem = "unknown set " $1
		else if (($1, $3) in seen) problem = $3 " twice in " $1
		else if ($3 in packages && packages[$3] != package) problem = $3 " differs between sets"
		if (problem) { print problem; exit }
		seen[$1, $3] = 1; packages[$3] = package
	}' "$new")
[ -z "$bad" ] || fail "$bad in packages.lock"

cat <<'END'
Alpine fixes vulnerabilities with new versions of its packages. Its database lists hardly any of the kernel, so each newer kernel counts as a security update.
END
# shellcheck source=build/bird/source
bird=$(. build/bird/source && echo "$PACKAGE")
# What the copyright notices here were collected from, such as " popt=1.19 ".
notices=$(for f in build/licenses/notices/*; do
	sed -n '1s/^From the source of \([^ ]*\) \(.*\):$/\1=\2/p' "$f"
done | tr '\n' ' ')
awk -v known="$bird" -v notices=" $notices" '
	/^#/ || NF < 7 { next }
	{
		license = $7
		for (i = 8; i <= NF; i++) license = license " " $i
		ships = $1 ~ /^(image|boot|container|kernel-.*)$/
	}
	FILENAME == ARGV[1] {
		version[$3] = $4; sum[$3] = $6; licenses[$3] = license; origin[$3] = $5
		if (ships) shipped[$3] = 1
		next
	}
	{
		if (!($3 in now)) { names[++count] = $3 }
		now[$3] = $4; newsum[$3] = $6; newlicense[$3] = license; origin[$3] = $5
		if (ships) ship[$3] = 1
	}
	# Packages of one source with the same versions share a line.
	# As code, so that nothing in a name or license becomes a link.
	function code(text) { return "`" text "`" }
	function add(rank, name, text,   key) {
		key = origin[name] SUBSEP text
		if (!(key in members)) { keys[++lines] = key; what[key] = text; from[key] = origin[name]; ranks[key] = rank }
		if (rank < ranks[key]) ranks[key] = rank
		members[key] = members[key] (members[key] == "" ? "" : ", ") code(name)
	}
	function rank(name, ships) {
		if (name == "linux-lts" || name == "linux-virt" || name == "bird") return 1
		return ships ? 2 : 3
	}
	function section(title, r,   i, k, begun) {
		for (i = 1; i <= lines; i++) {
			k = keys[i]
			if (ranks[k] != r) continue
			if (!begun++) print "\n" title ":\n"
			print "- " code(from[k]) " " what[k] (members[k] == code(from[k]) ? "" : " (" members[k] ")")
		}
	}
	function todo(text) {
		if (!todos++) print "\nTo do before a merge, see docs/maintenance.md:\n"
		print "- " text
	}
	END {
		for (i = 1; i <= count; i++) {
			n = names[i]
			r = rank(n, n in ship)
			if (!(n in version)) add(r, n, code(now[n]) ", new")
			else if (version[n] != now[n]) add(r, n, code(version[n]) " → " code(now[n]))
			else if (sum[n] != newsum[n]) add(r, n, code(now[n]) ", another file of the same version")
		}
		for (n in version) if (!(n in now)) gone[++g] = n
		for (i = 2; i <= g; i++) # for the same order everywhere
			for (j = i; j > 1 && gone[j] < gone[j-1]; j--) { t = gone[j]; gone[j] = gone[j-1]; gone[j-1] = t }
		for (i = 1; i <= g; i++) add(rank(gone[i], gone[i] in shipped), gone[i], code(version[gone[i]]) ", not needed any more")

		if (now["bird"] != known) todo("BIRD: all builds and tests fail until build/bird has been compared with " code(now["bird"]) " and names it. It is for " code(known) " now.")
		for (i = 1; i <= count; i++) {
			n = names[i]
			if (!(n in ship)) continue
			if (!(n in shipped)) todo(code(n) " did not ship before: it needs a license text. Its license is " code(newlicense[n]) ".")
			else if (licenses[n] != newlicense[n]) todo(code(n) " has another license: " code(newlicense[n]) ", before " code(licenses[n]) ".")
		}
		for (i = 1; i <= count; i++) {
			n = names[i]; o = origin[n]; upstream = now[n]
			sub(/-r[0-9]+$/, "", upstream)
			if (!(n in ship) || !index(notices, " " o "=") || index(notices, " " o "=" upstream " ") || o in old) continue
			old[o] = 1
			collect = collect (collect == "" ? "" : ", ") code(o)
		}
		if (collect != "") todo("Run `make notices` on this branch and commit the result. Tests fail until it has the copyright notices of the new versions of " collect ".")
		section("Kernel and BIRD", 1)
		section("Other packages that ship", 2)
		section("Tools to build and test, which do not ship", 3)
	}' build/packages.lock "$new"
images=$(grep -ohE "[a-z][a-z/-]*:[a-z0-9.-]+$digest" "$1/Makefile" | sort -u | while read -r image; do
	grep -qF "$image" Makefile || echo "- \`${image%@*}\`"
done)
[ -z "$images" ] || printf '\nImages in the Makefile, same version built again:\n\n%s\n' "$images"
