package netif

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/supervise"
)

// Lasting is an address under which others can reach an interface.
type Lasting struct {
	netip.Addr
	Static bool // it stays until somebody removes it
	// Age is how long it is there, and Renewed how long ago its lifetime was last set.
	Age, Renewed time.Duration
}

// LastingAddresses returns the addresses of an interface, in any routing instance: static ones
// first, the oldest at the front, and then those that were renewed last. It leaves out link-local ones, those that are not
// checked yet, and those that are about to go.
func LastingAddresses(name string) ([]Lasting, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	out, err := perFamily(func(family int) ([]Lasting, error) { return lasting(l.Attrs().Index, family) })
	if err != nil {
		return nil, fmt.Errorf("list addresses of %s: %w", name, err)
	}
	slices.SortStableFunc(out, func(a, b Lasting) int {
		switch {
		case a.Static && b.Static:
			return cmp.Compare(b.Age, a.Age)
		case a.Static:
			return -1
		case b.Static:
			return 1
		}
		return cmp.Compare(a.Renewed, b.Renewed)
	})
	return out, nil
}

// tick is the unit of the times of addresses.
const tick = 10 * time.Millisecond

// since returns the time since a stamp of the kernel. It counts from its start with 32 bits,
// which are enough for 497 days.
func since(now, stamp uint32) time.Duration {
	ticks := now - stamp
	if -ticks < uint32(time.Minute/tick) {
		return 0 // it was set after we have looked at the clock
	}
	return time.Duration(ticks) * tick
}

// lasting asks the kernel, as the library leaves out when something has happened.
func lasting(index, family int) (out []Lasting, err error) {
	var up unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &up); err != nil {
		return nil, err
	}
	now := uint32(time.Duration(up.Nano()) / tick)
	req := nl.NewNetlinkRequest(unix.RTM_GETADDR, unix.NLM_F_DUMP)
	req.AddData(nl.NewIfInfomsg(family))
	messages, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWADDR)
	if err != nil {
		return nil, err
	}
	unusable := uint32(unix.IFA_F_DEPRECATED | unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED)
	if family == netlink.FAMILY_V6 {
		unusable |= unix.IFA_F_TEMPORARY // the same bit means something else for IPv4
	}
	for _, m := range messages {
		head := nl.DeserializeIfAddrmsg(m)
		if int(head.Index) != index {
			continue
		}
		attrs, err := nl.ParseRouteAttr(m[head.Len():])
		if err != nil {
			return nil, err
		}
		flags := uint32(head.Flags)
		var a Lasting
		var local bool
		for _, x := range attrs {
			switch x.Attr.Type {
			case unix.IFA_LOCAL: // the other one is that of the peer then
				a.Addr, local = netip.AddrFromSlice(x.Value)
			case unix.IFA_ADDRESS:
				if !local {
					a.Addr, _ = netip.AddrFromSlice(x.Value)
				}
			case unix.IFA_FLAGS:
				flags = nl.NativeEndian().Uint32(x.Value)
			case unix.IFA_CACHEINFO:
				times := nl.DeserializeIfaCacheInfo(x.Value)
				a.Age, a.Renewed = since(now, times.Cstamp), since(now, times.Tstamp)
			}
		}
		a.Static = flags&unix.IFA_F_PERMANENT != 0
		if a.IsGlobalUnicast() && flags&unusable == 0 {
			out = append(out, a)
		}
	}
	return out, nil
}

// WatchAddresses calls changed when an address appears, changes or goes, until ctx ends. It
// also does so at first: what has changed before nobody has seen.
func WatchAddresses(ctx context.Context, changed func()) error {
	updates := make(chan netlink.AddrUpdate, 16)
	done := make(chan struct{})
	if err := netlink.AddrSubscribeWithOptions(updates, done, netlink.AddrSubscribeOptions{}); err != nil {
		close(done)
		return err
	}
	defer func() {
		close(done)
		supervise.Go("addresses", func() { // the library must not wait for a reader
			for range updates {
				continue // until it closes the channel
			}
		})
	}()
	changed()
	for {
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-updates:
			if !ok {
				return errors.New("the kernel stopped reporting addresses")
			}
			changed()
		}
	}
}
