package cli

import (
	"cmp"
	"context"
	"fmt"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/hardware"
)

func showHardware(s *Shell, ctx context.Context) error {
	h, err := client.Get[hardware.Hardware](ctx, s.Client, "/v1/system/hardware", nil)
	if err != nil {
		return err
	}
	yes := map[bool]string{true: "yes", false: "no"}
	return s.show(h, func() {
		if h.Container {
			s.printf("This container shares the processors and memory of its host.\n\n")
		}
		var facts [][2]string
		row := func(name, text string) { facts = append(facts, [2]string{name, text}) }
		group := func(name string, pairs ...string) {
			for i := 0; i < len(pairs); i += 2 {
				if pairs[i+1] == "" {
					continue // the machine does not tell
				}
				if name != "" {
					row(name, "")
					name = ""
				}
				row("  "+pairs[i]+":", pairs[i+1])
			}
		}
		for _, p := range []struct {
			name string
			hardware.Part
		}{{"Machine", h.Machine}, {"Board", h.Board}, {"Chassis", h.Chassis}} {
			group(p.name, "Manufacturer", p.Manufacturer, "Model", p.Model, "Version", p.Version, "Serial number", p.Serial)
		}
		f, secure := h.Firmware, ""
		if f.SecureBoot != nil {
			secure = map[bool]string{true: "on", false: "off"}[*f.SecureBoot]
		}
		group("Firmware", "Vendor", f.Vendor, "Version", f.Version, "Date", f.Date, "Boot mode", f.Boot, "Secure Boot", secure)
		p := h.Processor
		group("Processor", "Model", p.Model, "Count", fmt.Sprintf("%s, %s, %s", plural(p.Sockets, "socket"), plural(p.Cores, "core"), plural(p.Threads, "thread")),
			"Microcode", p.Microcode, "AES", yes[p.AES])
		row("Memory:", fmt.Sprintf("%d MiB", h.Memory>>20))
		row("Virtual:", yes[h.Virtual])
		s.pairs(facts)
		if len(h.Cards) == 0 {
			return
		}
		s.printf("\n")
		s.sorted([]field{{name: "Interface"}, {name: "PCI address"}, {name: "PCI ID"}, {name: "Driver"}}, each(h.Cards, func(c hardware.Card) []string {
			return []string{cmp.Or(c.Interface, none), cmp.Or(c.Address, none), cmp.Or(c.ID, none), cmp.Or(c.Driver, none)}
		}))
	})
}

func plural(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}
