package netif

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestLinkSettings(t *testing.T) {
	requireNamespace(t)
	// The kernel reports a fixed mode for virtual cables, but no way to
	// change it. Changes are tested in virtual machines.
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}))
	t.Cleanup(func() { _ = Kernel{}.Delete("veth0") })
	s, err := getLinkSettings("veth0")
	must(t, err)
	if m := s.mode(); m.Speed != 10000 || m.Duplex != "full" || m.Autoneg {
		t.Errorf("mode %+v", m)
	}
	if err := (Kernel{}).SetLinkMode("veth0", LinkMode{Speed: 1000, Duplex: "full"}); !errors.Is(err, ErrLinkMode) {
		t.Errorf("err = %v", err)
	}
	if err := (Kernel{}).SetLinkMode("none", LinkMode{}); err == nil {
		t.Error("changed a card that does not exist")
	}
}

func TestWantedLinkSettings(t *testing.T) {
	s := &linkSettings{words: 2, speed: speedUnknown, duplex: 0xff}
	if m := s.mode(); m != (LinkMode{}) {
		t.Errorf("unknown mode %+v", m)
	}
	if err := s.want(LinkMode{Autoneg: true}); !errors.Is(err, ErrLinkMode) {
		t.Errorf("negotiation without support: %v", err)
	}
	s.masks[0], s.masks[1] = autonegBit|1, 7
	must(t, s.want(LinkMode{Speed: 100, Duplex: "half"}))
	if m := s.mode(); m != (LinkMode{Speed: 100, Duplex: "half"}) {
		t.Errorf("fixed mode %+v", m)
	}
	must(t, s.want(LinkMode{Autoneg: true}))
	if !s.mode().Autoneg || s.masks[2] != autonegBit|1 || s.masks[3] != 7 || s.masks[4] != 0 {
		t.Errorf("does not offer what it supports: %v", s.masks[:6])
	}
}

func TestSetMAC(t *testing.T) {
	k := requireNamespace(t)
	must(t, k.Create("dum3", Dummy))
	t.Cleanup(func() { _ = k.Delete("dum3") })
	must(t, k.SetMAC("dum3", "02:00:00:00:00:05"))
	if l := link(t, k, "dum3"); l.MAC != "02:00:00:00:00:05" {
		t.Errorf("mac %s", l.MAC)
	}
	if k.SetMAC("dum3", "02") == nil || k.SetMAC("dum9", "02:00:00:00:00:05") == nil {
		t.Error("errors ignored")
	}
}
