package netif

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/vrf"
)

// RouteMarks implements Backend. A second rule stops packets that find nothing
// in the table of their instance, such as one that could not be created. They
// must not leave through the default instance.
func (Kernel) RouteMarks(instances map[uint32]string, prune bool) error {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := whole(func() ([]netlink.Rule, error) { return netlink.RuleList(family) })
		if family == netlink.FAMILY_V6 && errors.Is(err, unix.EAFNOSUPPORT) {
			continue // a kernel without IPv6
		}
		if err != nil {
			return err
		}
		type key struct {
			mark            uint32
			priority, table int
		}
		have := map[key]bool{}
		for _, r := range rules {
			if r.Priority != markRule && r.Priority != markRule+1 {
				continue
			}
			name, ok := instances[r.Mark]
			if ok && (r.Priority == markRule+1 || r.Table == vrf.Table(name)) {
				have[key{r.Mark, r.Priority, r.Table}] = true
			} else if prune {
				r.Family = family
				if err := netlink.RuleDel(&r); err != nil {
					return err
				}
			}
		}
		for mark, name := range instances {
			stop := netlink.NewRule()
			stop.Family, stop.Priority, stop.Mark, stop.Type = family, markRule+1, mark, unix.RTN_UNREACHABLE
			lookup := netlink.NewRule()
			lookup.Family, lookup.Priority, lookup.Mark, lookup.Table = family, markRule, mark, vrf.Table(name)
			for _, r := range []*netlink.Rule{stop, lookup} {
				if have[key{mark, r.Priority, r.Table}] {
					continue
				}
				if err := netlink.RuleAdd(r); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ReceiveFromInstances implements Backend. The setting is for IPv6 as well.
func (Kernel) ReceiveFromInstances(on bool) error {
	const file = "/proc/sys/net/ipv4/udp_l3mdev_accept"
	value := map[bool]string{false: "0", true: "1"}[on]
	if readLine(file) == value {
		return nil
	}
	err := os.WriteFile(file, []byte(value), 0o644)
	switch {
	case err == nil, !on && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.EROFS)):
		return nil // without support there is nothing to turn off
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("the kernel has no support for routing instances, module vrf")
	case errors.Is(err, unix.EROFS):
		return errors.New("a tunnel in a routing instance needs a container with the setting net.ipv4.udp_l3mdev_accept=1")
	}
	return fmt.Errorf("receive packets from routing instances: %w", err)
}
