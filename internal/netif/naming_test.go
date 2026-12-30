package netif

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestAssign(t *testing.T) {
	configured := func(names ...string) func(string) bool {
		return func(n string) bool { return slices.Contains(names, n) }
	}
	first := []Card{{"eth0", "pci3"}, {"eth1", "pci4"}}
	tests := map[string]struct {
		present, known []Card
		reserved       func(string) bool
		want           string
	}{
		"first boot goes by slot":                       {[]Card{{"eth0", "pci4"}, {"eth1", "pci3"}}, nil, configured(), "pci3=eth0 pci4=eth1"},
		"order of discovery does not matter":            {[]Card{{"eth0", "pci4"}, {"eth1", "pci3"}}, first, configured(), "pci3=eth0 pci4=eth1"},
		"a card in front of the others changes nothing": {[]Card{{"eth0", "pci1"}, {"eth1", "pci3"}, {"eth2", "pci4"}}, first, configured(), "pci1=eth2 pci3=eth0 pci4=eth1"},
		"a configured name waits for its card":          {[]Card{{"eth0", "pci4"}, {"eth1", "pci5"}}, first, configured("eth0"), "pci3=eth0 pci4=eth1 pci5=eth2"},
		"an unused name is free again":                  {[]Card{{"eth0", "pci4"}, {"eth1", "pci5"}}, first, configured(), "pci4=eth1 pci5=eth0"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, x := range assign(tt.present, tt.known, tt.reserved) {
				got = append(got, x.Slot+"="+x.Name)
			}
			slices.Sort(got)
			if s := strings.Join(got, " "); s != tt.want {
				t.Errorf("got %q, want %q", s, tt.want)
			}
		})
	}
}

func TestNameCards(t *testing.T) {
	requireNamespace(t)
	// Dummy interfaces play the cards, a directory tree plays sysfs.
	sys := t.TempDir()
	plug := func(name, slot string) {
		t.Helper()
		must(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}))
		must(t, os.MkdirAll(filepath.Join(sys, "devices", slot, "virtio7"), 0o755))
		must(t, os.MkdirAll(filepath.Join(sys, "class/net", name), 0o755))
		must(t, os.Symlink(filepath.Join(sys, "devices", slot, "virtio7"), filepath.Join(sys, "class/net", name, "device")))
	}
	mac := func(name string) string {
		t.Helper()
		l, err := netlink.LinkByName(name)
		must(t, err)
		return l.Attrs().HardwareAddr.String()
	}
	plug("eth10", "pci9")
	plug("eth11", "pci3")
	late, early := mac("eth10"), mac("eth11")
	t.Cleanup(func() {
		for _, n := range []string{"eth20", "eth21"} {
			_ = Kernel{}.Delete(n)
		}
	})

	file := filepath.Join(t.TempDir(), "cards.json")
	// Names chosen earlier, the wrong way round for the kernel's order.
	const saved = `[{"name":"eth20","slot":"/devices/pci3"},{"name":"eth21","slot":"/devices/pci9"},{"name":"eth22","slot":"/devices/pci1"}]`
	must(t, os.WriteFile(file, []byte(saved), 0o600))
	must(t, NameCards(sys, file, func(n string) bool { return n != "eth22" }))
	if mac("eth20") != early || mac("eth21") != late {
		t.Error("cards have the wrong names")
	}
	b, err := os.ReadFile(file)
	must(t, err)
	if strings.Contains(string(b), "eth22") || !strings.Contains(string(b), "eth21") {
		t.Errorf("remembered: %s", b)
	}

	must(t, os.WriteFile(file, []byte("damaged"), 0o600))
	if err := NameCards(filepath.Join(sys, "none"), file, func(string) bool { return false }); err == nil {
		t.Error("damage was not reported")
	}
	must(t, NameCards(filepath.Join(sys, "none"), file, func(string) bool { return false })) // repaired
}
