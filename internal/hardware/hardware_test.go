package hardware

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func write(t *testing.T, content string, parts ...string) {
	t.Helper()
	name := filepath.Join(parts...)
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target string, parts ...string) {
	t.Helper()
	name := filepath.Join(parts...)
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
}

func TestRead(t *testing.T) {
	sys, proc := t.TempDir(), t.TempDir()
	for name, v := range map[string]string{
		"sys_vendor": "ACME\n", "product_name": "Router 9\x1b[31m\n", "product_version": "Default string\n", "product_serial": "S1\n",
		"board_vendor": "To be filled by O.E.M.\n", "board_name": "B1\n", "board_serial": "None\n", "chassis_serial": "0123456789\n",
		"bios_vendor": "coreboot\n", "bios_version": "1.2\n", "bios_date": "04/15/2026\n",
	} {
		write(t, v, sys, "class/dmi/id", name)
	}
	params := make([]byte, 4096)
	params[secureBootOffset] = secureBootDisabled
	write(t, string(params), sys, "kernel/boot_params/data")
	write(t, "", sys, "firmware/efi/runtime")
	// A card, two of virtual machines, and an interface without a card.
	pci := filepath.Join(sys, "devices/pci0000:00")
	for _, a := range []string{"0000:01:00.0", "0000:02:00.0"} {
		write(t, "0x8086\n", pci, a, "vendor")
		write(t, "0x15f3\n", pci, a, "device")
	}
	link(t, "/drivers/igc", pci, "0000:01:00.0/driver")
	link(t, "/drivers/virtio_net", pci, "0000:02:00.0/virtio0/driver")
	link(t, filepath.Join(pci, "0000:01:00.0"), sys, "class/net/eth0/device")
	link(t, filepath.Join(pci, "0000:02:00.0/virtio0"), sys, "class/net/eth1/device")
	link(t, "/drivers/hv_netvsc", sys, "devices/vmbus/1/driver")
	link(t, filepath.Join(sys, "devices/vmbus/1"), sys, "class/net/eth2/device")
	write(t, "", sys, "class/net/dum0/address")
	cpu := "processor\t: 0\nmodel name\t: ACME  CPU\nmicrocode\t: 0x17\nphysical id\t: 0\ncore id\t\t: 0\nflags\t\t: fpu aes\n\n"
	write(t, cpu+cpu, proc, "cpuinfo")

	off := false
	want := Hardware{
		Machine:   Part{Manufacturer: "ACME", Model: "Router 9 [31m", Version: "Default string"},
		Board:     Part{Manufacturer: "To be filled by O.E.M.", Model: "B1"},
		Firmware:  Firmware{Vendor: "coreboot", Version: "1.2", Date: "04/15/2026", Boot: "UEFI", SecureBoot: &off},
		Processor: Processor{Model: "ACME CPU", Sockets: 1, Cores: 1, Threads: 2, Microcode: "0x17", AES: true},
		Cards:     []Card{{"eth0", "0000:01:00.0", "8086:15f3", "igc"}, {"eth1", "0000:02:00.0", "8086:15f3", "virtio_net"}, {Interface: "eth2", Driver: "hv_netvsc"}},
	}
	got := Read(sys, proc)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if s := ReadSerials(sys); s != (Serials{"S1", "None", "0123456789"}) {
		t.Errorf("serial numbers %+v", s)
	}
	if i := Identify(sys); i != (Identity{"ACME", "Router 9 [31m", "1.2"}) {
		t.Errorf("identity %+v", i)
	}
}

// Boards without tables, and virtual processors that are not numbered.
func TestReadLittle(t *testing.T) {
	proc := t.TempDir()
	write(t, "processor\t: 0\nflags\t: hypervisor\n\nprocessor\t: 1\nflags\t: hypervisor\n", proc, "cpuinfo")
	want := Hardware{Virtual: true, Firmware: Firmware{Boot: "BIOS"}, Processor: Processor{Sockets: 1, Cores: 2, Threads: 2}, Cards: []Card{}}
	if got := Read(t.TempDir(), proc); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestSecureBoot(t *testing.T) {
	sys := t.TempDir()
	write(t, "", sys, "firmware/efi/runtime")
	for state, want := range map[byte]string{0: "unknown", 1: "unknown", secureBootDisabled: "off", secureBootEnabled: "on"} {
		params := make([]byte, 4096)
		params[secureBootOffset] = state
		write(t, string(params), sys, "kernel/boot_params/data")
		got := "unknown"
		if s := firmware(sys).SecureBoot; s != nil {
			got = map[bool]string{true: "on", false: "off"}[*s]
		}
		if got != want {
			t.Errorf("state %d is %s", state, got)
		}
	}
}

// Both processors number their cores from 0.
func TestSockets(t *testing.T) {
	proc, text := t.TempDir(), ""
	for _, ids := range [][2]string{{"0", "0"}, {"0", "1"}, {"1", "0"}, {"1", "1"}} {
		text += "processor\t: 0\nphysical id\t: " + ids[0] + "\ncore id\t: " + ids[1] + "\n\n"
	}
	write(t, text, proc, "cpuinfo")
	if p, _ := Processors(proc); p.Sockets != 2 || p.Cores != 4 || p.Threads != 4 {
		t.Errorf("%+v", p)
	}
}

func TestNames(t *testing.T) {
	for want, i := range map[string]Identity{
		"ACME R9": {Manufacturer: "ACME", Model: "R9"}, "Acme R9": {Manufacturer: "ACME", Model: "Acme R9"}, "ACME": {Manufacturer: "ACME"}, "": {},
	} {
		if i.String() != want {
			t.Errorf("%+v is called %q", i, i)
		}
	}
}
