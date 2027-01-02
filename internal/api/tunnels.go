package api

import (
	"net/netip"
	"slices"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/netif"
)

func (s *Server) tunnels() ([]netif.TunnelStatus, error) {
	l, err := s.Status.Tunnels()
	if err != nil {
		return nil, err
	}
	links, err := s.Status.Links()
	if err != nil {
		return nil, err
	}
	addOuter(l, links, s.Engine.Running())
	return l, nil
}

// addOuter adds to the state of tunnels what the kernel does not know: the
// instance and the source addresses are not settings of its own, and whether the
// interface is up is not one of WireGuard.
func addOuter(tunnels []netif.TunnelStatus, links []netif.Link, c *config.Node) {
	for i, t := range tunnels {
		tunnels[i].Up = slices.ContainsFunc(links, func(l netif.Link) bool { return l.Name == t.Name && l.Up })
	}
	for _, o := range interfaces.Outers(c) {
		i := slices.IndexFunc(tunnels, func(t netif.TunnelStatus) bool { return t.Name == o.Interface })
		if i < 0 {
			continue
		}
		tunnels[i].Instance = o.Instance
		for _, a := range o.Sources {
			present := slices.ContainsFunc(links, func(l netif.Link) bool {
				return l.Instance == o.Instance && slices.ContainsFunc(l.Addresses, func(p netip.Prefix) bool { return p.Addr() == a })
			})
			tunnels[i].Sources = append(tunnels[i].Sources, netif.TunnelSource{Address: a, Missing: !present})
		}
	}
}
