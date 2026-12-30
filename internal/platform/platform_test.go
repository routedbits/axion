package platform

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/image"
)

// machine creates /proc, /sys and /dev of a VM with an installed and an empty disk.
func machine(t *testing.T) (*Machine, *Root) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"proc/cmdline":               "quiet axion.slot=a console=ttyS0,115200\n",
		"proc/sys/kernel/osrelease":  "7.3.11-0-virt\n",
		"proc/uptime":                "61.52 100.00\n",
		"proc/meminfo":               "MemTotal:         123456 kB\nMemFree:           1 kB\nMemAvailable:      65432 kB\n",
		"sys/block/vda/size":         "2097152\n",
		"sys/block/vda/ro":           "0\n",
		"sys/block/vda/device/model": "QEMU HARDDISK   \n",
		"sys/block/vda/vda2/uevent":  "DEVTYPE=partition\nPARTNAME=axion-esp\n",
		"sys/block/vda/vda3/uevent":  "DEVTYPE=partition\nPARTNAME=axion-a\n",
		"sys/block/vda/vda4/uevent":  "DEVTYPE=partition\nPARTNAME=axion-b\n",
		"sys/block/vdb/size":         "4194304\n",
		"sys/block/vdb/vdb3/uevent":  "DEVTYPE=partition\nPARTNAME=axion-a\n",
		"sys/block/sr0/size":         "100000\n",
		"sys/block/loop0/size":       "100000\n",
		"sys/block/vdc/size":         "0\n",
		"sys/block/vdd/size":         "8\n",
		"sys/block/vdd/ro":           "1\n",
		"dev/vda4":                   strings.Repeat("x", 100),
		"run/root-device":            "vda3\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	j := func(s string) string { return filepath.Join(dir, s) }
	r := &Root{Sys: j("sys"), Dev: j("dev"), Work: j("run"), Bundle: j("none"), SlotSet: &image.Slots{Running: "a"}}
	return &Machine{System: r, Version: "1", Slot: "a", Proc: j("proc"), Sys: j("sys")}, r
}

func TestInfo(t *testing.T) {
	m, _ := machine(t)
	i, err := m.Info()
	if err != nil || i.Kernel != "7.3.11-0-virt" || i.Uptime != 61 || i.MemoryTotal != 123456<<10 || i.MemoryFree != 65432<<10 || i.Slot != "a" {
		t.Errorf("%+v, %v", i, err)
	}
	if s := Cmdline(m.Proc, "axion.slot"); s != "a" {
		t.Errorf("slot %q", s)
	}
	if s := Cmdline(m.Proc, "axion.nope"); s != "" {
		t.Errorf("got %q", s)
	}
	m.Proc = "/nonexistent"
	if _, err := m.Info(); err == nil {
		t.Error("no error")
	}
}

func TestDisksListsOnlyTargets(t *testing.T) {
	m, _ := machine(t)
	got, err := m.Disks()
	want := []api.Disk{{Name: "vda", Size: 1 << 30, Model: "QEMU HARDDISK"}, {Name: "vdb", Size: 2 << 30}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v", got, err)
	}
	m.Sys = "/nonexistent"
	if _, err := m.Disks(); err == nil {
		t.Error("no error")
	}
}

func TestOpenSlotStaysOnTheSystemDisk(t *testing.T) {
	_, r := machine(t)
	p, err := r.OpenSlot("axion-b", true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if n, err := p.Size(); n != 100 || err != nil {
		t.Errorf("size %d, %v", n, err)
	}
	if err := p.Sync(); err != nil {
		t.Error(err)
	}
	if d, err := r.partition("vdb", "axion-a"); err != nil || filepath.Base(d) != "vdb3" {
		t.Errorf("%s, %v", d, err)
	}
	if _, err := r.OpenSlot("axion-config", false); err == nil {
		t.Error("found a partition that is not there")
	}
	if err := os.Remove(filepath.Join(r.Work, "root-device")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.OpenSlot("axion-b", false); err == nil {
		t.Error("guessed the system disk")
	}
	if _, err := (Env{r}).Load(); err == nil {
		t.Error("read an environment from nowhere")
	}
}

func TestInstallRefusals(t *testing.T) {
	_, r := machine(t)
	install := func(disk, want string) {
		t.Helper()
		if _, err := r.Install(context.Background(), disk); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", disk, err, want)
		}
	}
	install("vdb", "already installed")
	r.SlotSet.Running = ""
	install("sr0", "no disk")
	install("../vda", "no disk")
	install("vdb", "no such file") // no bundle
}

func TestKey(t *testing.T) {
	f := filepath.Join(t.TempDir(), "key")
	pub, _, _ := ed25519.GenerateKey(nil)
	if err := os.WriteFile(f, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := Key(f); err != nil || !k.Equal(pub) {
		t.Error(k, err)
	}
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Key(f); err == nil {
		t.Error("bad key accepted")
	}
	if _, err := Key(f + "x"); err == nil {
		t.Error("missing key accepted")
	}
}

func TestContainerLeavesTheHostAlone(t *testing.T) {
	m, r := machine(t)
	r.SlotSet.Running, m.Container = "", true
	stopped := make(chan bool, 2)
	r.Stop = func() { stopped <- true }
	if i, err := m.Info(); err != nil || !i.Container {
		t.Errorf("%+v, %v", i, err)
	}
	if d, err := m.Disks(); err != nil || len(d) != 0 {
		t.Errorf("offers the disks of the host: %v, %v", d, err)
	}
	if _, err := m.Install(context.Background(), "vdb"); !errors.Is(err, ErrContainer) {
		t.Errorf("install: %v", err)
	}
	for _, f := range []func() error{m.Reboot, m.PowerOff} {
		if err := f(); err != nil {
			t.Error(err)
		}
		<-stopped
	}
}

// denied is a container whose runtime does not let it change its name.
type denied struct {
	System
	asked *[]string
}

func (d denied) SetHostname(name string) error { *d.asked = append(*d.asked, name); return nil }

func TestHostname(t *testing.T) {
	var asked []string
	m, r := machine(t)
	m.System, m.Container = denied{r, &asked}, true
	given, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ set, want string }{{"edge1", "edge1"}, {"", given}} {
		if err := m.SetHostname(tt.set); err != nil {
			t.Fatal(err)
		}
		if i, err := m.Info(); err != nil || i.Hostname != tt.want {
			t.Errorf("after %q: %q, %v; want %q", tt.set, i.Hostname, err, tt.want)
		}
	}
	m.Container = false
	if err := m.SetHostname(""); err != nil || !slices.Equal(asked, []string{"edge1", DefaultHostname}) {
		t.Errorf("the kernel was told %q, %v", asked, err)
	}
}
