package netif

import (
	"context"
	"errors"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// settleTime is how long to wait for more cards, they often come in groups.
const settleTime = time.Second

// WatchCards calls f with the names of network cards that appear until ctx
// ends. Cards that exist already are not reported. A card with a new name is
// new as well: container runtimes plug in cards first and name them later.
func WatchCards(ctx context.Context, f func(names []string)) error {
	updates := make(chan netlink.LinkUpdate, 16)
	done := make(chan struct{})
	defer close(done)
	var failure error
	err := netlink.LinkSubscribeWithOptions(updates, done, netlink.LinkSubscribeOptions{ErrorCallback: func(err error) { failure = err }})
	if err != nil {
		return err
	}
	seen := map[int]string{} // names by index
	links, err := whole(netlink.LinkList)
	if err != nil {
		return err
	}
	for _, l := range links {
		seen[l.Attrs().Index] = l.Attrs().Name
	}
	var fresh []string
	var settled <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case u, ok := <-updates:
			if !ok {
				return errors.Join(errors.New("the kernel stopped reporting links"), failure)
			}
			index := u.Attrs().Index
			switch {
			case u.Header.Type == unix.RTM_DELLINK:
				delete(seen, index)
			case seen[index] != u.Attrs().Name:
				seen[index] = u.Attrs().Name
				if kindOf(u.Link) == Ethernet {
					fresh = append(fresh, u.Attrs().Name)
					settled = time.After(settleTime)
				}
			}
		case <-settled:
			f(fresh)
			fresh, settled = nil, nil
		}
	}
}
