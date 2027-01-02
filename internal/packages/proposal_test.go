package packages

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// propose runs build/proposal.sh for changed versions of the real files.
func propose(t *testing.T, change func(lock, makefile string) (string, string)) (string, error) {
	t.Helper()
	dir := t.TempDir()
	read := func(file string) string {
		b, err := os.ReadFile(filepath.Join("../..", file))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	lock, makefile := change(read("build/packages.lock"), read("Makefile"))
	for name, s := range map[string]string{"packages.lock": lock, "Makefile": makefile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("../../build/proposal.sh", dir).CombinedOutput()
	return string(out), err
}

// edit changes the fields of a package in all sets.
func edit(lock, name string, change func(f []string)) string {
	lines := strings.Split(lock, "\n")
	for i, l := range lines {
		if f := strings.SplitN(l, " ", 7); len(f) == 7 && f[2] == name {
			change(f)
			lines[i] = strings.Join(f, " ")
		}
	}
	return strings.Join(lines, "\n")
}

func TestProposalNamesWhatIsNew(t *testing.T) {
	sum := strings.Repeat("0", 64)
	out, err := propose(t, func(lock, makefile string) (string, string) {
		for _, name := range []string{"linux-lts", "linux-virt", "bird", "knot", "qemu-img", "ngtcp2", "ngtcp2-gnutls", "tcpdump"} {
			lock = edit(lock, name, func(f []string) { f[3], f[5] = "99-r0", sum })
		}
		// Built again, from the same source.
		lock = edit(lock, "popt", func(f []string) { f[3], f[5] = regexp.MustCompile(`-r.*`).ReplaceAllString(f[3], "-r99"), sum })
		lock = edit(lock, "nftables", func(f []string) { f[6] = "MIT" })
		lock += "image main libnew 1.0-r0 libnew " + sum + " BSD-2-Clause\n"
		return lock, makefile
	})
	if err != nil {
		t.Fatal(err, out)
	}
	at := 0
	for _, want := range []string{
		"- BIRD: all builds and tests fail until build/bird has been compared with `99-r0`",
		"- `nftables` has another license: `MIT`, before ",
		"- `libnew` did not ship before",
		"- Run `make notices` on this branch and commit the result. Tests fail until it has the copyright notices of the new versions of `ngtcp2`, `tcpdump`.\n",
		"Kernel and BIRD:",
		" → `99-r0` (`linux-virt`, `linux-lts`)\n",
		"Other packages that ship:",
		"- `knot` ",
		"- `libnew` `1.0-r0`, new\n",
		"Tools to build and test",
		"- `qemu` ",
	} {
		i := strings.Index(out[at:], want)
		if i < 0 {
			t.Fatalf("no %q where it belongs in:\n%s", want, out)
		}
		at += i
	}
}

// The files come from where unknown packages ran.
func TestProposalRefusesOtherChanges(t *testing.T) {
	sum := strings.Repeat("0", 64)
	digest := regexp.MustCompile(`@sha256:[0-9a-f]{64}`)
	hide := func(l string) string { // a newer kernel behind a line with the old one
		old := regexp.MustCompile(`(?m)^kernel-lts( main linux-lts .*\n)`).FindStringSubmatch(l)[1]
		return edit(l, "linux-lts", func(f []string) { f[3], f[5] = "99-r0", sum }) + "SET" + old
	}
	for name, c := range map[string]struct {
		change func(lock, makefile string) (string, string)
		want   string
	}{
		"command in the Makefile": {func(l, m string) (string, string) { return l, m + "\techo\n" }, "more than digests"},
		"another image":           {func(l, m string) (string, string) { return l, strings.Replace(m, "= golang:", "= other:", 1) }, "more than digests"},
		"image without digest":    {func(l, m string) (string, string) { return l, digest.ReplaceAllString(m, "@") }, "more than digests"},
		"pretended digest":        {func(l, m string) (string, string) { return l, digest.ReplaceAllString(m, "@digest") }, "more than digests"},
		"additional digest": {func(l, m string) (string, string) {
			return l, strings.Replace(m, "ALPINE = v", "ALPINE = @sha256:"+sum+"v", 1)
		}, "more than digests"},
		"NUL in the Makefile": {func(l, m string) (string, string) { return l, m + "\x00" }, "Makefile has unusual characters"},
		"NUL in the lock":     {func(l, m string) (string, string) { return strings.Replace(l, " MIT\n", " MIT\x00\n", 1), m }, "packages.lock has unusual characters"},
		"another release":     {func(l, m string) (string, string) { return strings.Replace(l, "#release v", "#release w", 1), m }, "the first lines"},
		"another line":        {func(l, m string) (string, string) { return l + "@everybody\n", m }, "line "},
		"license with a colon": {func(l, m string) (string, string) {
			return edit(l, "bird", func(f []string) { f[6] = "custom:ISC" }), m
		}, "of packages.lock, package bird\n"},
		"unknown set":       {func(l, m string) (string, string) { return strings.Replace(hide(l), "SET", "zzz", 1), m }, "unknown set zzz"},
		"repeated package":  {func(l, m string) (string, string) { return strings.Replace(hide(l), "SET", "kernel-lts", 1), m }, "linux-lts twice in kernel-lts"},
		"different in sets": {func(l, m string) (string, string) { return strings.Replace(hide(l), "SET", "test", 1), m }, "linux-lts differs between sets"},
	} {
		if out, err := propose(t, c.change); err == nil || !strings.HasPrefix(out, "unexpected change: ") || !strings.Contains(out, c.want) {
			t.Errorf("%s: err = %v\n%s", name, err, out)
		}
	}
	if out, err := propose(t, func(l, m string) (string, string) { return l, m }); err != nil {
		t.Errorf("no change: %v\n%s", err, out)
	}
}
