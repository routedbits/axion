package cli

import (
	"cmp"
	"context"
	"fmt"
	"time"

	"github.com/routedbits/axion/internal/client"
	nat64feature "github.com/routedbits/axion/internal/features/nat64"
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/vrf"
)

func showNAT64(s *Shell, ctx context.Context) error {
	st, err := client.Get[nat64feature.State](ctx, s.Client, "/v1/nat64", nil)
	if err != nil {
		return err
	}
	return s.show(st, func() {
		if !st.Enabled {
			s.printf("NAT64 is not configured.\n")
			return
		}
		s.tracked(ctx)
		s.summary([][2]string{
			{"Prefix", st.Prefix}, {"IPv6 instance", cmp.Or(st.Instance, vrf.Default)},
			{"Address", cmp.Or(st.Address, "that of the outgoing interface")}, {"Ports", st.Ports}, {"IPv4 instance", cmp.Or(st.Outside, vrf.Default)},
			{"Clients", fmt.Sprintf("%s of %s", count(uint64(st.Clients)), count(uint64(st.Limit)))},
			{"Clients per /64", fmt.Sprintf("up to %s, %s in the largest", count(uint64(st.Share)), count(uint64(st.Largest)))},
			{"Sessions per client", "up to " + count(uint64(st.Sessions))},
		})
		s.printf("\n")
		s.list([]field{{name: "Dropped because of"}, {name: "Packets", right: true}}, [][]string{
			{"source not allowed", count(st.Sources)},
			{"private destination", count(st.Destinations)},
			{"too many clients", count(st.Full)},
			{"too many clients in a /64", count(st.Crowded)},
			{"too many sessions", count(st.Excess)},
			{"no session", count(st.Unsolicited)},
			{"unknown client", count(st.Unknown)},
			{"not translatable", count(st.Unsupported)},
		})
	})
}

func showNAT64Clients(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]nat64.Client](ctx, s.Client, "/v1/nat64/clients", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.sorted([]field{{name: "Client"}, {name: "Address in filters", rank: 2}, {name: "Idle", right: true}}, each(l, func(c nat64.Client) []string {
			return []string{c.Address.String(), c.Inside.String(), duration(time.Duration(c.Idle) * time.Second)}
		}))
	})
}
