package interfaces

import (
	"strconv"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/netif"
)

// SessionPorts returns the UDP ports that VXLAN and L2TP use.
func SessionPorts(root *config.Node) (ports []string) {
	for _, s := range Segments(root) {
		if !s.Disabled {
			ports = append(ports, strconv.Itoa(int(s.Port)))
		}
	}
	for _, s := range Sessions(root) {
		if s.Encapsulation == netif.OverUDP && !s.Disabled {
			ports = append(ports, strconv.Itoa(int(s.LocalPort)))
		}
	}
	return ports
}
