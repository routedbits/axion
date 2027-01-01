// Package hardware tells which machine this is: what its firmware, processors
// and network cards say about themselves.
package hardware

import (
	"bufio"
	"bytes"
	"cmp"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Identity is what a machine is called.
type Identity struct {
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	Firmware     string `json:"firmware_version,omitempty"`
}

// String returns manufacturer and model. Some models begin with the manufacturer.
func (i Identity) String() string {
	if strings.HasPrefix(strings.ToLower(i.Model), strings.ToLower(i.Manufacturer)) {
		return i.Model
	}
	return strings.TrimSpace(i.Manufacturer + " " + i.Model)
}

// Part is the machine, its board or its case.
type Part struct {
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	Version      string `json:"version,omitempty"`
	Serial       string `json:"serial_number,omitempty"`
}

// Serials are the numbers of one machine in particular. Only root can read them.
type Serials struct {
	Machine string `json:"machine,omitempty"`
	Board   string `json:"board,omitempty"`
	Chassis string `json:"chassis,omitempty"`
}

// Firmware is the BIOS or its successor.
type Firmware struct {
	Vendor  string `json:"vendor,omitempty"`
	Version string `json:"version,omitempty"`
	Date    string `json:"date,omitempty"`      // as the vendor writes it
	Boot    string `json:"boot_mode,omitempty"` // "UEFI" or "BIOS"
	// SecureBoot is missing if the firmware does not know it.
	SecureBoot *bool `json:"secure_boot,omitempty"`
}

// Processor describes the processors, which are all the same.
type Processor struct {
	Model     string `json:"model,omitempty"`
	Sockets   int    `json:"sockets"`
	Cores     int    `json:"cores"`
	Threads   int    `json:"threads"`
	Microcode string `json:"microcode,omitempty"`
	AES       bool   `json:"aes"` // has instructions for it
}

// Card is a network card. One with several ports can be there for each of them.
// Those of some hypervisors are not on a PCI bus.
type Card struct {
	Interface string `json:"interface"`
	Address   string `json:"pci_address,omitempty"`
	ID        string `json:"pci_id,omitempty"` // vendor and device
	Driver    string `json:"driver,omitempty"`
}

// Hardware is all of it.
type Hardware struct {
	// Container means that all but the processors and memory is left out, as it
	// belongs to the host.
	Container bool      `json:"container"`
	Virtual   bool      `json:"virtual"`
	Machine   Part      `json:"machine,omitzero"`
	Board     Part      `json:"board,omitzero"`
	Chassis   Part      `json:"chassis,omitzero"`
	Firmware  Firmware  `json:"firmware,omitzero"`
	Processor Processor `json:"processor"`
	Memory    int64     `json:"memory_bytes"`
	Cards     []Card    `json:"network_cards"`
}

// Identify tells what the machine is called. sys is where sysfs is mounted.
func Identify(sys string) Identity {
	return Identity{dmi(sys, "sys_vendor"), dmi(sys, "product_name"), dmi(sys, "bios_version")}
}

// Read describes the machine, without serial numbers and memory.
func Read(sys, proc string) Hardware {
	h := Hardware{
		Machine:  Part{Manufacturer: dmi(sys, "sys_vendor"), Model: dmi(sys, "product_name"), Version: dmi(sys, "product_version")},
		Board:    Part{Manufacturer: dmi(sys, "board_vendor"), Model: dmi(sys, "board_name"), Version: dmi(sys, "board_version")},
		Chassis:  Part{Manufacturer: dmi(sys, "chassis_vendor"), Version: dmi(sys, "chassis_version")},
		Firmware: firmware(sys),
		Cards:    cards(sys),
	}
	h.Processor, h.Virtual = Processors(proc)
	return h
}

// ReadSerials needs root.
func ReadSerials(sys string) Serials {
	return Serials{dmi(sys, "product_serial"), dmi(sys, "board_serial"), dmi(sys, "chassis_serial")}
}

// Add completes the description of the machine.
func (h *Hardware) Add(s Serials) {
	h.Machine.Serial, h.Board.Serial, h.Chassis.Serial = s.Machine, s.Board, s.Chassis
}

// dmi returns a field as the firmware has filled it in, be it useful or not.
func dmi(sys, name string) string { return printable(read(sys, "class/dmi/id", name)) }

func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' ' // it reaches terminals
		}
		return r
	}, strings.ToValidUTF8(s, " "))
	return strings.TrimSpace(s)
}

func read(parts ...string) string {
	b, _ := os.ReadFile(filepath.Join(parts...)) // not every machine has every file
	return strings.TrimSpace(string(b))
}

// From linux/arch/x86/include/uapi/asm/bootparam.h and linux/include/linux/efi.h.
const (
	secureBootOffset   = 0x1ec
	secureBootDisabled = 2
	secureBootEnabled  = 3
)

func firmware(sys string) Firmware {
	f := Firmware{Vendor: dmi(sys, "bios_vendor"), Version: dmi(sys, "bios_version"), Date: dmi(sys, "bios_date"), Boot: "BIOS"}
	if _, err := os.Stat(filepath.Join(sys, "firmware/efi")); err != nil {
		return f
	}
	f.Boot = "UEFI"
	if b, err := os.ReadFile(filepath.Join(sys, "kernel/boot_params/data")); err == nil && len(b) > secureBootOffset {
		if v := b[secureBootOffset]; v == secureBootDisabled || v == secureBootEnabled {
			on := v == secureBootEnabled
			f.SecureBoot = &on
		}
	}
	return f
}

// Processors also tells whether they are those of a virtual machine.
func Processors(proc string) (p Processor, virtual bool) {
	b, _ := os.ReadFile(filepath.Join(proc, "cpuinfo")) // always there
	sockets, cores := map[string]bool{}, map[string]bool{}
	socket := "0"
	for lines := bufio.NewScanner(bytes.NewReader(b)); lines.Scan(); {
		name, value, _ := strings.Cut(lines.Text(), ":")
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(name) {
		case "processor":
			p.Threads++
		case "model name":
			p.Model = strings.Join(strings.Fields(printable(value)), " ")
		case "microcode":
			p.Microcode = value
		case "physical id":
			socket = value
			sockets[socket] = true
		case "core id":
			cores[socket+" "+value] = true
		case "flags":
			flags := strings.Fields(value)
			p.AES, virtual = slices.Contains(flags, "aes"), slices.Contains(flags, "hypervisor")
		}
	}
	// Kernels for one processor do not number them.
	p.Sockets, p.Cores = max(len(sockets), 1), cmp.Or(len(cores), p.Threads)
	return p, virtual
}

var pciAddress = regexp.MustCompile(`^[0-9a-f]{4,}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)

func cards(sys string) []Card {
	out := []Card{}
	names, _ := filepath.Glob(filepath.Join(sys, "class/net/*/device")) // the pattern is valid
	for _, n := range names {
		dir, err := filepath.EvalSymlinks(n)
		if err != nil {
			continue
		}
		c := Card{Interface: filepath.Base(filepath.Dir(n))}
		if d, err := os.Readlink(filepath.Join(dir, "driver")); err == nil {
			c.Driver = filepath.Base(d)
		}
		// Those of virtual machines have another device in between.
		for ; len(dir) > len(sys) && !pciAddress.MatchString(filepath.Base(dir)); dir = filepath.Dir(dir) {
		}
		if a := filepath.Base(dir); pciAddress.MatchString(a) {
			c.Address, c.ID = a, strings.TrimPrefix(read(dir, "vendor"), "0x")+":"+strings.TrimPrefix(read(dir, "device"), "0x")
		}
		out = append(out, c)
	}
	return out
}
