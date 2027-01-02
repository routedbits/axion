//go:build e2e

package e2e

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
)

// TestUpgradeFromOlder upgrades a router that runs an earlier version, goes
// back, and upgrades again. AXION_OLD is the disk image of that version, signed with the same key.
func TestUpgradeFromOlder(t *testing.T) {
	old := os.Getenv("AXION_OLD")
	if old == "" {
		t.Skip("needs the disk image of an older version in AXION_OLD")
	}
	const port = "18533"
	disk := drive(overlay(t, old))
	v := boot(t, args(disk, nic(port))...)
	v.configure(management("old1"))
	c := remote(t, port)
	check(t, c.Load(ctx, "text", "merge", strings.NewReader(`system { services { ssh { enable; allow-passwords; } } }
interfaces { dum0 { family inet { address 10.255.0.1/32; } } }
routing-options { router-id 10.255.0.1; autonomous-system 65001; }
protocols { bgp { group g { type external; peer-as 65002; neighbor 10.0.2.77 { authentication-key s3cret; } } } }`)))
	check(t, c.Commit(ctx, api.CommitRequest{Comment: "from the old version"}))

	type state struct {
		TLS, SSH, Config string
		Commits          []api.Commit
	}
	look := func() (s state, version string) {
		t.Helper()
		i, err := client.Get[api.Info](ctx, c, "/v1/system", nil)
		check(t, err)
		s.TLS, s.SSH = i.TLSFingerprint, i.SSHFingerprint
		s.Config, err = c.Config(ctx, "running", "set", nil)
		check(t, err)
		s.Commits, err = client.Get[[]api.Commit](ctx, c, "/v1/config/history", nil)
		check(t, err)
		return s, i.Version
	}
	before, first := look()
	if !strings.Contains(before.Config, "encrypted-password $pbkdf2") || !strings.Contains(before.Config, "s3cret") || len(before.Commits) < 2 {
		t.Fatalf("before: %+v", before)
	}
	again := func() {
		t.Helper()
		reboot(t, v, c)
		v = boot(t, args(disk, nic(port))...)
		c = remote(t, port)
	}
	upgrade := func() {
		t.Helper()
		f, err := os.Open(out + "axion.img")
		check(t, err)
		defer func() { _ = f.Close() }()
		check(t, c.Upgrade(ctx, f, api.UpgradeOptions{}, nil))
		again()
	}

	upgrade()
	wantSlots(t, c, "a:ok running=false default=false next=false | b:ok running=true default=true next=false")
	after, second := look()
	t.Logf("from %s to %s", first, second)
	if first == second {
		t.Error("the version is the same")
	}
	if !reflect.DeepEqual(before, after) {
		t.Errorf("before: %+v\nafter:  %+v", before, after)
	}
	v.console()
	v.send("admin\r")
	v.expect("Password: ")
	v.send(password + "\r")
	v.expect("admin@old1> ")

	// The new version can write where the old one did.
	check(t, c.Load(ctx, "text", "merge", strings.NewReader("interfaces { dum1 { description new; } }")))
	check(t, c.Commit(ctx, api.CommitRequest{Comment: "from the new version"}))
	changed, _ := look()
	if len(changed.Commits) != len(before.Commits)+1 {
		t.Errorf("commits: %+v", changed.Commits)
	}

	// The old version reads what the new one has written, and both ways work.
	check(t, c.Do(ctx, "POST", "/v1/system/software/select", nil, api.SelectRequest{Slot: "a"}, nil))
	again()
	back, version := look()
	if version != first || !reflect.DeepEqual(back, changed) {
		t.Errorf("version %s: %+v\nwant %+v", version, back, changed)
	}
	check(t, c.Load(ctx, "text", "merge", strings.NewReader("interfaces { dum1 { description old; } }")))
	check(t, c.Commit(ctx, api.CommitRequest{Comment: "from the old version again"}))
	upgrade()
	last, version := look()
	if version != second || !strings.Contains(last.Config, "dum1 description old") {
		t.Errorf("version %s: %+v", version, last)
	}
	check(t, c.Rollback(ctx, 1))
	check(t, c.Commit(ctx, api.CommitRequest{}))
}

// TestUpgradeCannotReadConfiguration: a version that does not understand the saved configuration,
// such as after a statement was renamed, would run with an older one or none. It must not stay.
// A router that has no other way, or whose user wants it, never restarts because of this.
func TestUpgradeCannotReadConfiguration(t *testing.T) {
	const port, known, unknown = "18543", "enforce-first-as;", "enforce-first-xx;"
	file, dir := installed(t), t.TempDir()
	disk, card := drive(file), nic(port)
	card[1] += ",hostfwd=tcp:127.0.0.1:18544-10.0.2.15:22"
	command(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, "id"))
	key, err := os.ReadFile(filepath.Join(dir, "id.pub"))
	check(t, err)
	ssh := sshUser{dir, "18544"}
	// replace changes what is saved, in the file of the disk.
	replace := func(old, new string) {
		t.Helper()
		b, err := os.ReadFile(file)
		check(t, err)
		if !bytes.Contains(b, []byte(old)) {
			t.Fatalf("%q is not on the disk", old)
		}
		check(t, os.WriteFile(file, bytes.ReplaceAll(b, []byte(old), []byte(new)), 0o600))
	}
	v := boot(t, args(disk, card)...)
	v.configure(management("names1"))
	c := remote(t, port)
	check(t, c.Load(ctx, "text", "merge", strings.NewReader(`system { services { ssh { enable; } } login { user admin { authentication { ssh-key "`+strings.TrimSpace(string(key))+`"; } } } }
routing-options { router-id 10.0.2.15; autonomous-system 65001; }
protocols { bgp { group g { type external; peer-as 65002; enforce-first-as; neighbor 10.0.2.77; } } }`)))
	check(t, c.Commit(ctx, api.CommitRequest{}))
	f, err := os.Open(out + "axion.img")
	check(t, err)
	defer func() { _ = f.Close() }()
	check(t, c.Upgrade(ctx, f, api.UpgradeOptions{}, nil))
	reboot(t, v, c)

	// The new version returns without being asked, and does not start again by itself.
	replace(known, unknown)
	boot(t, args(disk, card)...).wait()
	replace(unknown, known) // the previous version has always known it
	v = boot(t, args(disk, card)...)
	c = remote(t, port)
	wantSlots(t, c, "a:ok running=true default=true next=false | b:ok running=false default=false next=false")
	ssh.eventually(t, "show configuration", "enforce-first-as")
	ssh.eventually(t, "show system", `it cannot use the saved configuration: line`)
	ssh.eventually(t, "show system software b", `unknown statement "enforce-first-xx"`)
	reboot(t, v, c)

	// A version that was kept does not restart. It says that it uses an older configuration.
	replace(known, unknown)
	v = boot(t, args(disk, card)...)
	c = remote(t, port)
	wantSlots(t, c, "a:ok running=true default=true next=false | b:ok running=false default=false next=false")
	i, err := client.Get[api.Info](ctx, c, "/v1/system", nil)
	check(t, err)
	if i.Unused == nil || i.Unused.Time.IsZero() || i.Unused.Active.IsZero() {
		t.Errorf("the router does not say which configuration is active: %+v", i)
	}
	reboot(t, v, c)

	// Whoever selects the other version in the boot menu gets it.
	v = boot(t, args(disk, card)...)
	v.expect("Recovery")
	v.send("\x1b[B\r")
	c = remote(t, port)
	wantSlots(t, c, "a:ok running=false default=false next=false | b:ok running=true default=true next=false")
}
