package netif

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"

	"github.com/routedbits/axion/internal/engine"
)

// The kernel names network cards in the order in which it finds them, which
// may change from boot to boot. NameCards makes the names permanent.

// Card is a physical or virtual network card and the name it has.
type Card struct {
	Name string `json:"name"`
	// Slot is where the card is plugged in, e.g. its PCI address.
	Slot string `json:"slot"`
}

// assign decides the names of the cards that are present. A card has the name
// of its slot, whatever its MAC address is. Cards in new slots get the lowest
// free ethN in slot order, so that adding one never renames the others. Names
// of empty slots stay taken as long as they are reserved.
func assign(present, known []Card, reserved func(name string) bool) []Card {
	out := slices.Clone(present)
	slices.SortFunc(out, func(a, b Card) int { return strings.Compare(a.Slot, b.Slot) })
	taken := map[string]bool{}
	for i := range out {
		out[i].Name = ""
	}
	for _, k := range known {
		if i := slices.IndexFunc(out, func(c Card) bool { return c.Slot == k.Slot }); i >= 0 {
			out[i].Name = k.Name
		} else if reserved(k.Name) {
			out = append(out, k)
		} else {
			continue
		}
		taken[k.Name] = true
	}
	for i := range out {
		for n := 0; out[i].Name == ""; n++ {
			if name := fmt.Sprintf("eth%d", n); !taken[name] {
				out[i].Name, taken[name] = name, true
			}
		}
	}
	return out
}

// virtio devices are numbered in the order of discovery as well.
var unstable = regexp.MustCompile(`/virtio[0-9]+$`)

func cards(sys string) ([]Card, error) {
	links, err := whole(netlink.LinkList)
	if err != nil {
		return nil, err
	}
	var out []Card
	for _, l := range links {
		if slot := slotOf(sys, l.Attrs().Name); slot != "" {
			out = append(out, Card{l.Attrs().Name, slot})
		}
	}
	return out, nil
}

// slotOf returns the place of a network card, or nothing for interfaces that
// exist in software only.
func slotOf(sys, name string) string {
	dir := filepath.Join(sys, "class/net", name)
	device, err := filepath.EvalSymlinks(filepath.Join(dir, "device"))
	if err != nil {
		return ""
	}
	slot := unstable.ReplaceAllString(strings.TrimPrefix(device, sys), "")
	// Some cards have several ports behind one PCI function.
	if port := readLine(filepath.Join(dir, "dev_port")); port != "" && port != "0" {
		slot += "/port" + port
	}
	return slot
}

func readLine(file string) string {
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// NameCards gives every network card its permanent name and remembers it in a
// file. reserved tells whether the configuration refers to a name.
func NameCards(sys, file string, reserved func(name string) bool) error {
	present, err := cards(sys)
	if err != nil {
		return err
	}
	var known []Card
	raw, readErr := os.ReadFile(file)
	if readErr == nil {
		readErr = json.Unmarshal(raw, &known)
	}
	if errors.Is(readErr, fs.ErrNotExist) {
		readErr = nil
	}
	want := assign(present, known, reserved)
	if err := rename(present, want); err != nil {
		return errors.Join(readErr, err)
	}
	if readErr == nil && slices.Equal(want, known) {
		return nil
	}
	b, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		return err
	}
	return errors.Join(readErr, engine.WriteFileAtomic(file, b, 0o600))
}

// rename goes through temporary names, because cards may swap theirs.
func rename(present, want []Card) error {
	type step struct{ from, to string }
	var first, second []step
	for i, c := range present {
		w := slices.IndexFunc(want, func(x Card) bool { return x.Slot == c.Slot })
		if want[w].Name != c.Name {
			tmp := fmt.Sprintf("rename%d", i)
			first = append(first, step{c.Name, tmp})
			second = append(second, step{tmp, want[w].Name})
		}
	}
	var errs []error
	for _, s := range append(first, second...) {
		err := withLink(s.from, func(l netlink.Link) error {
			// The kernel refuses to rename an active interface.
			return errors.Join(netlink.LinkSetDown(l), netlink.LinkSetName(l, s.to))
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("rename %s to %s: %w", s.from, s.to, err))
		}
	}
	return errors.Join(errs...)
}
