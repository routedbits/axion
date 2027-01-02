package netif

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestUnwanted(t *testing.T) {
	all := Offloads{NoRxChecksum: true, NoTxChecksum: true, NoRxMerge: true, NoTxSegmentation: true}
	for name, want := range map[string]bool{"tx-checksum-ip-generic": true, "rx-lro": true, "rx-gro-hw": true, "tx-tcp6-segmentation": true,
		"tx-checksum-fcoe-crc": false, "tx-fcoe-segmentation": false, "rx-hashing": false, "tx-scatter-gather": false} {
		if got := all.unwanted(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestPerQueue(t *testing.T) {
	names := []string{"rx_packets", "rx_queue_1_packets", "rx0_packets", "tx-1.packets", "rx0_drops", "tx_queue_0_dropped", "rx_queue_0_xdp_packets", "rx_queue_0_bytes"}
	got := perQueue(names, []uint64{1, 2, 3, 4, 5, 6, 7, 8})
	n := func(v uint64) *uint64 { return &v }
	want := []QueueCounters{{Queue: 0, RxPackets: n(3), RxDropped: n(5), TxDropped: n(6)}, {Queue: 1, RxPackets: n(2), TxPackets: n(4)}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}

func TestInterrupts(t *testing.T) {
	const text = `           CPU0       CPU1
  4:          7          7   IO-APIC   4-edge      ttyS0
 25:          1   28770401   PCI-MSI 294913-edge      virtio2-input.0
 26:          3          0   PCI-MSI 294914-edge      virtio2-output.0
NMI:          9          9   Non-maskable interrupts
`
	if got := interrupts(text, map[string]bool{"25": true, "26": true}); !slices.Equal(got, []uint64{4, 28770401}) {
		t.Errorf("got %v", got)
	}
	if got := interrupts(text, nil); got != nil {
		t.Errorf("a card without interrupts has %v", got)
	}
}

// TestLargerRing: routers with little memory, and cards that nobody has measured, keep the default
// of the driver.
func TestLargerRing(t *testing.T) {
	for _, tt := range []struct {
		driver  string
		up      bool
		memory  uint64
		rx, max uint32
		want    uint32
	}{
		{"igc", false, 4 << 30, 256, 4096, 1024},
		{"igc", true, 4 << 30, 256, 4096, 0},
		{"igc", false, 2 << 30, 256, 4096, 0},
		{"igc", false, 4 << 30, 2048, 4096, 0},
		{"igc", false, 4 << 30, 256, 512, 0},
		{"virtio_net", false, 4 << 30, 256, 1024, 0},
	} {
		if n := largerRing(tt.driver, tt.up, tt.memory, &rings{rx: tt.rx, maxRx: tt.max}); n != tt.want {
			t.Errorf("%+v: %d", tt, n)
		}
	}
}

func TestOffloads(t *testing.T) {
	k := requireNamespace(t)
	old := changedFile
	changedFile = filepath.Join(t.TempDir(), "cards.json")
	defer func() { changedFile = old }()
	const card = "veth-o1"
	plug := func(queues int) {
		t.Helper()
		a := netlink.NewLinkAttrs()
		a.Name, a.NumTxQueues, a.NumRxQueues = card, queues, queues
		must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "veth-o2"}))
	}
	plug(4)
	defer func() { must(t, k.Delete(card)) }()

	features := func(about Offloads) (on []string) {
		t.Helper()
		all, err := getFeatures(card)
		must(t, err)
		for _, f := range all {
			if about.unwanted(f.Name) && f.wanted && !f.Fixed {
				on = append(on, f.Name)
			}
		}
		return on
	}
	state := func() sizes {
		t.Helper()
		s, err := queues(card)
		must(t, err)
		return s
	}
	// The driver has a different default for each direction.
	must(t, setQueues(card, sizes{4, 1}))
	groups := []Offloads{{NoRxChecksum: true}, {NoTxChecksum: true}, {NoTxSegmentation: true}, {NoRxMerge: true}}
	var defaults [][]string
	for _, g := range groups {
		defaults = append(defaults, features(g))
	}
	if !slices.Contains(defaults[2], "tx-tcp-segmentation") || len(defaults[1]) == 0 {
		t.Fatalf("unexpected defaults: %v", defaults)
	}
	for _, o := range []Offloads{{NoTxChecksum: true}, {NoRxMerge: true, Queues: 2}, {NoTxChecksum: true, NoTxSegmentation: true}, {Queues: 4}, {}} {
		for range 2 { // the second time changes nothing
			must(t, k.SetOffloads(card, o))
			for i, off := range []bool{o.NoRxChecksum, o.NoTxChecksum, o.NoTxSegmentation, o.NoRxMerge} {
				if got := features(groups[i]); off && len(got) > 0 || !off && !slices.Equal(got, defaults[i]) {
					t.Errorf("%+v: on are %v, at first %v", o, got, defaults[i])
				}
			}
			want := sizes{4, 1}
			if o.Queues > 0 {
				want = sizes{o.Queues, o.Queues}
			}
			if got := state(); got != want {
				t.Errorf("%+v: queues %+v, want %+v", o, got, want)
			}
		}
	}
	if all, err := loadChanged(); err != nil || len(all) > 0 {
		t.Errorf("the defaults are back, but still remembered: %+v, %v", all, err)
	}

	for want, o := range map[string]Offloads{"offload queues: the network card has up to 4": {Queues: 9}, "offload ring-size: the network card does not support this": {RingSize: 512}} {
		if err := k.SetOffloads(card, o); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v", o, err)
		}
		must(t, k.SetOffloads(card, Offloads{}))
	}
	if got := state(); got != (sizes{4, 1}) {
		t.Errorf("queues after a failure: %+v", got)
	}

	// Another card with the same name has defaults of its own.
	must(t, k.SetOffloads(card, Offloads{Queues: 2}))
	must(t, k.Delete(card))
	plug(3)
	first := state()
	must(t, k.SetOffloads(card, Offloads{}))
	if got := state(); got != first {
		t.Errorf("queues of the new card: %+v, want %+v", got, first)
	}

	must(t, os.WriteFile(changedFile, nil, 0o600))
	must(t, k.SetOffloads(card, Offloads{}))
	must(t, k.SetOffloads(card, Offloads{Queues: 2}))
}

// TestAdjust has a driver that rounds, and one that fails.
func TestAdjust(t *testing.T) {
	have, calls := sizes{256, 128}, 0
	var failure error
	get := func() (sizes, error) { return have, nil }
	set := func(s sizes) error {
		calls++
		if failure == nil {
			have = sizes{(s.Rx + 7) / 8 * 8, (s.Tx + 7) / 8 * 8}
		}
		return failure
	}
	var was *adjusted
	for _, tt := range []struct {
		want    int
		failure error
		have    sizes
		calls   int
	}{
		{0, nil, sizes{256, 128}, 0}, {100, nil, sizes{104, 104}, 1}, {100, nil, sizes{104, 104}, 1},
		{0, unix.EBUSY, sizes{104, 104}, 2}, {0, nil, sizes{256, 128}, 3}, {0, nil, sizes{256, 128}, 3},
	} {
		failure = tt.failure
		err := adjust(tt.want, &was, func() error { return nil }, get, set)
		if !errors.Is(err, tt.failure) || have != tt.have || calls != tt.calls {
			t.Errorf("%+v: %v, have %+v after %d calls", tt, err, have, calls)
		}
	}
	if was != nil {
		t.Errorf("still remembered: %+v", was)
	}
}
