package cli

import (
	"context"
	"net/url"
	"slices"
	"strconv"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/netif"
)

const offloadHelp = "What the network card does by itself, its queues, and the processors behind them"

// showOffload describes all network cards, or one if there is a name.
func showOffload(s *Shell, ctx context.Context, name string) error {
	l, err := client.Get[[]netif.Offloading](ctx, s.Client, "/v1/offloads", url.Values{"interface": {name}})
	if err != nil {
		return err
	}
	return s.show(l, func() {
		for n, o := range l {
			if n > 0 {
				s.printf("\n")
			}
			s.printf("%s:\n", s.paint(bold, o.Interface))
			state := func(names ...string) string { return featureState(o.Features, names) }
			facts := [][2]string{
				{"Checksums", "received " + state("rx-checksum") + ", sent " + state("tx-checksum-ip-generic", "tx-checksum-ipv4", "tx-checksum-ipv6")},
				{"Split on sending", "TCP " + state("tx-tcp-segmentation", "tx-tcp6-segmentation") + ", other " + state("tx-generic-segmentation")},
				{"Join received", "GRO " + state("rx-gro") + ", LRO " + state("rx-lro")},
				{"VLAN tags", "received " + state("rx-vlan-hw-parse") + ", sent " + state("tx-vlan-hw-insert")},
			}
			amount := func(name string, a netif.Amount) {
				if a.Max > 0 {
					facts = append(facts, [2]string{name, count(uint64(a.Have)) + " of " + count(uint64(a.Max))})
				}
			}
			amount("Queues", o.Queues)
			amount("Ring size, received", o.RxRing)
			amount("Ring size, sent", o.TxRing)
			s.facts(facts)
			if len(o.Counters) > 0 {
				s.printf("\n")
				s.list([]field{{name: "  Queue"}, {name: "Received", right: true}, {name: "Dropped", right: true}, {name: "Sent", right: true}, {name: "Dropped", right: true}}, each(o.Counters, func(q netif.QueueCounters) []string {
					return []string{"  " + strconv.Itoa(q.Queue), counted(q.RxPackets), counted(q.RxDropped), counted(q.TxPackets), counted(q.TxDropped)}
				}))
			}
			if len(o.Interrupts) > 0 {
				s.printf("\n")
				rows := each(o.Interrupts, func(n uint64) []string { return []string{"", count(n)} })
				for cpu := range rows {
					rows[cpu][0] = "  " + strconv.Itoa(cpu)
				}
				s.list([]field{{name: "  Processor"}, {name: "Interrupts", right: true}}, rows)
			}
		}
		if len(l) == 0 {
			s.printf("None.\n")
		}
	})
}

// counted is a counter that not all drivers have.
func counted(n *uint64) string {
	if n == nil {
		return "-"
	}
	return count(*n)
}

// featureState is on if one of the features is.
func featureState(all []netif.Feature, names []string) string {
	state := "not possible"
	for _, f := range all {
		if !slices.Contains(names, f.Name) {
			continue
		}
		if f.On {
			return "on"
		}
		if !f.Fixed {
			state = "off"
		}
	}
	return state
}
