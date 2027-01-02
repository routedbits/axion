package netif

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Offloads says what differs from the defaults of a network card and its
// driver. Zero leaves a setting alone.
type Offloads struct {
	NoRxChecksum, NoTxChecksum  bool
	NoRxMerge, NoTxSegmentation bool
	Queues, RingSize            int
}

// Offloading is what a network card does for the processors, and how it
// spreads the rest over them.
type Offloading struct {
	Interface string    `json:"interface"`
	Driver    string    `json:"driver,omitempty"`
	Features  []Feature `json:"features"`
	Queues    Amount    `json:"queues"`
	RxRing    Amount    `json:"rx_ring"`
	TxRing    Amount    `json:"tx_ring"`
	// Counters are those of each queue, if the driver has them.
	Counters []QueueCounters `json:"queue_counters,omitempty"`
	// Interrupts that the card has sent to each processor.
	Interrupts []uint64 `json:"interrupts,omitempty"`
}

// Feature is a feature of a card with the name that the kernel gives it.
type Feature struct {
	Name  string `json:"name"`
	On    bool   `json:"on"`
	Fixed bool   `json:"fixed,omitempty"` // cannot be changed
	// wanted is on even if the feature waits for another one.
	wanted bool
}

// Amount is a setting with its limit. Both are 0 if the card does not tell.
type Amount struct {
	Have int `json:"have"`
	Max  int `json:"max"`
}

// QueueCounters count since the driver was started. Nothing means that the
// driver does not count this.
type QueueCounters struct {
	Queue     int     `json:"queue"`
	RxPackets *uint64 `json:"rx_packets,omitempty"`
	RxDropped *uint64 `json:"rx_dropped,omitempty"`
	TxPackets *uint64 `json:"tx_packets,omitempty"`
	TxDropped *uint64 `json:"tx_dropped,omitempty"`
}

// unwanted tells whether a feature of the kernel has to be off.
func (o Offloads) unwanted(feature string) bool {
	if strings.Contains(feature, "fcoe") {
		return false // storage, which some cards cannot turn off and nobody routes
	}
	return o.NoRxChecksum && feature == "rx-checksum" ||
		o.NoTxChecksum && strings.HasPrefix(feature, "tx-checksum-") ||
		o.NoRxMerge && (strings.HasPrefix(feature, "rx-gro") || feature == "rx-lro") ||
		o.NoTxSegmentation && strings.HasSuffix(feature, "-segmentation")
}

// Sets of names, see enum ethtool_stringset.
const (
	statistics = 1
	features   = 4
)

const nameLength = 32

// maxNames is far above what any driver has.
const maxNames = 1 << 14

// cardMu keeps the number of statistics, which depends on the queues, the same
// while they are read.
var cardMu sync.Mutex

var errNames = errors.New("the network card has changed meanwhile")

// cardNames returns the names of a set, in the order of its values.
func cardNames(card string, set uint32) ([]string, error) {
	info := struct {
		cmd, _ uint32
		mask   uint64
		count  uint32
	}{cmd: unix.ETHTOOL_GSSET_INFO, mask: 1 << set}
	if err := ioctl(card, unsafe.Pointer(&info)); err != nil {
		return nil, err
	}
	if info.mask == 0 || info.count == 0 || info.count > maxNames {
		return nil, unix.EOPNOTSUPP
	}
	const head = 12
	b := make([]byte, head+nameLength*int(info.count))
	binary.NativeEndian.PutUint32(b, unix.ETHTOOL_GSTRINGS)
	binary.NativeEndian.PutUint32(b[4:], set)
	binary.NativeEndian.PutUint32(b[8:], info.count)
	if err := ioctl(card, unsafe.Pointer(&b[0])); err != nil {
		return nil, err
	}
	if binary.NativeEndian.Uint32(b[8:]) != info.count {
		return nil, errNames
	}
	out := make([]string, info.count)
	for i := range out {
		name, _, _ := bytes.Cut(b[head+i*nameLength:head+(i+1)*nameLength], []byte{0})
		out[i] = string(name)
	}
	return out, nil
}

// getFeatures returns all features, in the order of their bits.
func getFeatures(card string) ([]Feature, error) {
	names, err := cardNames(card, features)
	if err != nil {
		return nil, err
	}
	blocks := (len(names) + 31) / 32
	b := make([]uint32, 2+4*blocks)
	b[0], b[1] = unix.ETHTOOL_GFEATURES, uint32(blocks)
	if err := ioctl(card, unsafe.Pointer(&b[0])); err != nil {
		return nil, err
	}
	out := make([]Feature, len(names))
	for i, name := range names {
		// available, requested, active, never changed
		has := func(word int) bool { return b[2+4*(i/32)+word]&(1<<(i%32)) != 0 }
		out[i] = Feature{Name: name, On: has(2), Fixed: !has(0) || has(3), wanted: has(1)}
	}
	return out, nil
}

// setFeatures turns features on or off.
func setFeatures(card string, all []Feature, change []string, on bool) error {
	if len(change) == 0 {
		return nil
	}
	blocks := (len(all) + 31) / 32
	b := make([]uint32, 2+2*blocks)
	b[0], b[1] = unix.ETHTOOL_SFEATURES, uint32(blocks)
	for i, f := range all {
		if slices.Contains(change, f.Name) && !f.Fixed {
			b[2+2*(i/32)] |= 1 << (i % 32)
			if on {
				b[3+2*(i/32)] |= 1 << (i % 32)
			}
		}
	}
	return ioctl(card, unsafe.Pointer(&b[0]))
}

// channels is struct ethtool_channels. A combined one serves both directions.
type channels struct {
	cmd                                 uint32
	maxRx, maxTx, maxOther, maxCombined uint32
	rx, tx, other, combined             uint32
}

func (c *channels) amount() Amount {
	if c.maxCombined > 0 {
		return Amount{int(c.combined), int(c.maxCombined)}
	}
	return Amount{int(c.rx), int(min(c.maxRx, c.maxTx))}
}

func getChannels(card string) (*channels, error) {
	c := &channels{cmd: unix.ETHTOOL_GCHANNELS}
	return c, ioctl(card, unsafe.Pointer(c))
}

// rings is struct ethtool_ringparam.
type rings struct {
	cmd                             uint32
	maxRx, maxMini, maxJumbo, maxTx uint32
	rx, mini, jumbo, tx             uint32
}

func getRings(card string) (*rings, error) {
	r := &rings{cmd: unix.ETHTOOL_GRINGPARAM}
	return r, ioctl(card, unsafe.Pointer(r))
}

// sizes are for received and sent packets.
type sizes struct {
	Rx int `json:"rx"`
	Tx int `json:"tx"`
}

// adjusted is a setting that differs from its default.
type adjusted struct {
	Default sizes `json:"default"`
	// Drivers may round what they are asked for. Remembering both prevents
	// that each commit sets it again, which may stop the link.
	Asked int   `json:"asked,omitempty"`
	Got   sizes `json:"got,omitzero"`
}

// changed remembers what the defaults of a card were, until they are back.
type changed struct {
	// Card tells it from another one that gets the same name later.
	Card     string    `json:"card"`
	Features []string  `json:"features,omitempty"` // that were on
	Queues   *adjusted `json:"queues,omitempty"`
	Rings    *adjusted `json:"rings,omitempty"`
}

// identity is different for each card that is plugged in, and after each start
// of the machine or container: these start the first process again.
func identity(card string) (string, error) {
	l, err := netlink.LinkByName(card)
	if err != nil {
		return "", err
	}
	first, err := os.ReadFile("/proc/1/stat")
	if err != nil {
		return "", err
	}
	_, stat, _ := strings.Cut(string(first), ") ") // behind the name, which may have spaces
	const startTime = 22 - 3
	started := ""
	if f := strings.Fields(stat); len(f) > startTime {
		started = f[startTime]
	}
	return fmt.Sprint(started, " ", l.Attrs().Index), nil
}

// changedFile lasts as long as the settings of the cards: until the machine
// starts again, but not only until the daemon does.
var changedFile = "/run/axion/cards.json"

// loadChanged starts anew if the file is damaged: the defaults are lost then,
// but the cards must work.
func loadChanged() (map[string]changed, error) {
	out := map[string]changed{}
	b, err := os.ReadFile(changedFile)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(b, &out) != nil || out == nil {
		return map[string]changed{}, nil
	}
	return out, nil
}

func saveChanged(all map[string]changed) error {
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	if err := os.WriteFile(changedFile+".new", b, 0o600); err != nil {
		return err
	}
	return os.Rename(changedFile+".new", changedFile)
}

// SetOffloads implements Backend.
func (Kernel) SetOffloads(card string, want Offloads) error {
	cardMu.Lock()
	defer cardMu.Unlock()
	all, err := loadChanged()
	if err != nil {
		return fmt.Errorf("read the defaults of network cards: %w", err)
	}
	was, touched := all[card]
	if !touched {
		enlargeRing(card)
	}
	if want == (Offloads{}) && !touched {
		return nil
	}
	id, err := identity(card)
	if err != nil {
		return err
	}
	if was.Card != id {
		was = changed{Card: id}
	}
	// The defaults are saved before anything changes.
	save := func() error { all[card] = was; return saveChanged(all) }
	errs := []error{
		explain("offload", offloadFeatures(card, want, &was, save)),
		explain("offload queues", adjust(want.Queues, &was.Queues, save, func() (sizes, error) { return queues(card) }, func(s sizes) error { return setQueues(card, s) })),
		explain("offload ring-size", adjust(want.RingSize, &was.Rings, save, func() (sizes, error) {
			r, err := getRings(card)
			return sizes{int(r.rx), int(r.tx)}, err
		}, func(s sizes) error { return setRings(card, s) })),
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if want == (Offloads{}) {
		delete(all, card)
		return saveChanged(all)
	}
	return nil
}

// largerRings are for drivers whose default loses packets in short bursts that the processors
// could forward. Only what was measured belongs here: on an I225-V, 1024 packets of 580 bytes in
// a row lose 46 % with 256, the default of igc, and none with 1024. The maximum rate is the same.
var largerRings = map[string]uint32{"igc": 1024}

// enoughMemory is what machines with 4 GB have. igc keeps a page of 4 KiB for each packet of the
// ring, in up to 4 queues: 16 MiB for a card that is up, instead of 4 MiB.
const enoughMemory = 3 << 30

// largerRing returns the size of the ring for received packets that a driver should have by
// default, or 0 if the ring should stay. That of a card that is up always does, because a change
// interrupts the link.
func largerRing(driver string, up bool, memory uint64, r *rings) uint32 {
	if n := largerRings[driver]; !up && memory >= enoughMemory && r.rx < n && n <= r.maxRx {
		return n
	}
	return 0
}

// enlargeRing changes the default of a card before it is used. What is configured comes on top of
// it. Cards also work without.
func enlargeRing(card string) {
	l, err := netlink.LinkByName(card)
	if err != nil {
		return
	}
	driver, err := os.Readlink(filepath.Join(sysfs, "class/net", card, "device/driver"))
	if err != nil {
		return // not a real card
	}
	var m unix.Sysinfo_t
	r, err := getRings(card)
	if err != nil || unix.Sysinfo(&m) != nil {
		return
	}
	up := l.Attrs().Flags&net.FlagUp != 0
	if n := largerRing(filepath.Base(driver), up, m.Totalram*uint64(m.Unit), r); n > 0 {
		if err := setRings(card, sizes{int(n), int(r.tx)}); err != nil {
			slog.Debug("cannot enlarge the ring of a network card", "interface", card, "error", err)
		}
	}
}

func queues(card string) (sizes, error) {
	c, err := getChannels(card)
	if c.maxCombined > 0 {
		return sizes{int(c.combined), int(c.combined)}, err
	}
	return sizes{int(c.rx), int(c.tx)}, err
}

func setQueues(card string, s sizes) error {
	c, err := getChannels(card)
	if err != nil {
		return err
	}
	if c.maxCombined > 0 {
		c.combined = uint32(s.Rx)
	} else {
		c.rx, c.tx = uint32(s.Rx), uint32(s.Tx)
	}
	if most := c.amount().Max; c.combined > c.maxCombined || c.rx > c.maxRx || c.tx > c.maxTx {
		return fmt.Errorf("the network card has up to %d", most)
	}
	c.cmd = unix.ETHTOOL_SCHANNELS
	return ioctl(card, unsafe.Pointer(c))
}

func setRings(card string, s sizes) error {
	r, err := getRings(card)
	if err != nil {
		return err
	}
	if s.Rx > int(r.maxRx) {
		return fmt.Errorf("the network card has up to %d", r.maxRx)
	}
	r.cmd, r.rx, r.tx = unix.ETHTOOL_SRINGPARAM, uint32(s.Rx), min(uint32(s.Tx), r.maxTx)
	return ioctl(card, unsafe.Pointer(r))
}

// adjust changes a setting, or returns to its default if nothing is wanted.
func adjust(want int, was **adjusted, save func() error, get func() (sizes, error), set func(sizes) error) error {
	if want == 0 && *was == nil {
		return nil
	}
	have, err := get()
	if err != nil {
		return err
	}
	if *was == nil {
		*was = &adjusted{Default: have}
		if err := save(); err != nil {
			return err
		}
	}
	a := *was
	if want == 0 {
		if have != a.Default {
			if err := set(a.Default); err != nil {
				return err
			}
		}
		*was = nil
		return save()
	}
	if want == a.Asked && have == a.Got {
		return nil
	}
	if target := (sizes{want, want}); have != target {
		if err := set(target); err != nil {
			return err
		}
	}
	a.Asked = want
	if a.Got, err = get(); err != nil {
		return err
	}
	return save()
}

func explain(what string, err error) error {
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("%s: the network card does not support this (%w)", what, err)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

func offloadFeatures(card string, want Offloads, was *changed, save func() error) error {
	want.Queues, want.RingSize = 0, 0
	if want == (Offloads{}) && len(was.Features) == 0 {
		return nil
	}
	all, err := getFeatures(card)
	if err != nil {
		return err
	}
	var off, on []string
	for _, f := range all {
		switch unwanted := want.unwanted(f.Name); {
		case f.Fixed:
		case unwanted && f.wanted:
			off = append(off, f.Name)
			if !slices.Contains(was.Features, f.Name) {
				was.Features = append(was.Features, f.Name)
			}
		case unwanted && f.On: // the driver has failed to turn it off before
			off = append(off, f.Name)
		case !unwanted && !f.wanted && slices.Contains(was.Features, f.Name):
			on = append(on, f.Name)
		}
	}
	if len(off) > 0 {
		if err := save(); err != nil {
			return err
		}
	}
	if err := errors.Join(setFeatures(card, all, off, false), setFeatures(card, all, on, true)); err != nil {
		return err
	}
	// The kernel does not fail if a card keeps something on.
	if all, err = getFeatures(card); err != nil {
		return err
	}
	var still []string
	for _, f := range all {
		if f.On && want.unwanted(f.Name) {
			still = append(still, f.Name)
		}
	}
	if len(still) > 0 {
		return fmt.Errorf("the network card cannot turn off %s", strings.Join(still, ", "))
	}
	was.Features = slices.DeleteFunc(was.Features, func(name string) bool { return slices.Contains(on, name) })
	return save()
}

// Offloading implements Backend.
func (k Kernel) Offloading(name string) ([]Offloading, error) {
	links, err := k.Links()
	if err != nil {
		return nil, err
	}
	cardMu.Lock()
	defer cardMu.Unlock()
	b, _ := os.ReadFile("/proc/interrupts")
	out := []Offloading{}
	for _, l := range links {
		if l.Kind != Ethernet || name != "" && name != l.Name {
			continue
		}
		o := Offloading{Interface: l.Name, Features: []Feature{}}
		if l.Hardware != nil {
			o.Driver = l.Hardware.Driver
		}
		// Cards without one of these are normal.
		if f, err := getFeatures(l.Name); err == nil {
			o.Features = slices.DeleteFunc(f, func(f Feature) bool { return f.Name == "" })
		}
		if c, err := getChannels(l.Name); err == nil {
			o.Queues = c.amount()
		}
		if r, err := getRings(l.Name); err == nil {
			o.RxRing, o.TxRing = Amount{int(r.rx), int(r.maxRx)}, Amount{int(r.tx), int(r.maxTx)}
		}
		o.Counters = queueCounters(l.Name)
		o.Interrupts = interrupts(string(b), cardInterrupts(sysfs, l.Name))
		out = append(out, o)
	}
	return out, nil
}

// queueStatistic matches the names that most drivers use, such as
// rx_queue_0_packets, rx0_drops and tx-3.packets.
var queueStatistic = regexp.MustCompile(`^(rx|tx)[-_]?(?:queue_)?(\d{1,4})[-_.](packets|drops|dropped)$`)

func queueCounters(card string) []QueueCounters {
	names, err := cardNames(card, statistics)
	if err != nil {
		return nil
	}
	b := make([]uint64, 1+len(names))
	head := (*[2]uint32)(unsafe.Pointer(&b[0]))
	head[0], head[1] = unix.ETHTOOL_GSTATS, uint32(len(names))
	if err := ioctl(card, unsafe.Pointer(&b[0])); err != nil {
		return nil
	}
	if int(head[1]) != len(names) {
		return nil // they have changed meanwhile
	}
	return perQueue(names, b[1:])
}

func perQueue(names []string, values []uint64) []QueueCounters {
	queues := map[int]*QueueCounters{}
	for i, name := range names {
		m := queueStatistic.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[2])
		q := queues[n]
		if q == nil {
			q = &QueueCounters{Queue: n}
			queues[n] = q
		}
		switch packets := m[3] == "packets"; {
		case m[1] == "rx" && packets:
			q.RxPackets = &values[i]
		case m[1] == "rx":
			q.RxDropped = &values[i]
		case packets:
			q.TxPackets = &values[i]
		default:
			q.TxDropped = &values[i]
		}
	}
	out := make([]QueueCounters, 0, len(queues))
	for _, q := range queues {
		out = append(out, *q)
	}
	slices.SortFunc(out, func(a, b QueueCounters) int { return a.Queue - b.Queue })
	return out
}

// cardInterrupts lists the numbers of the interrupts of a card. Those of a
// virtio card belong to the PCI device above it.
func cardInterrupts(sys, card string) map[string]bool {
	out := map[string]bool{}
	dir, err := filepath.EvalSymlinks(filepath.Join(sys, "class/net", card, "device"))
	if err != nil {
		return out
	}
	if strings.HasPrefix(filepath.Base(dir), "virtio") {
		dir = filepath.Dir(dir)
	}
	l, _ := os.ReadDir(filepath.Join(dir, "msi_irqs"))
	for _, e := range l {
		out[e.Name()] = true
	}
	return out
}

// interrupts adds up the lines of /proc/interrupts with these numbers, for
// each processor.
func interrupts(text string, numbers map[string]bool) []uint64 {
	if len(numbers) == 0 {
		return nil
	}
	lines := strings.Split(text, "\n")
	out := make([]uint64, len(strings.Fields(lines[0])))
	for _, line := range lines[1:] {
		number, counts, _ := strings.Cut(line, ":")
		if !numbers[strings.TrimSpace(number)] {
			continue
		}
		for i, v := range strings.Fields(counts) {
			if i == len(out) {
				break
			}
			n, _ := strconv.ParseUint(v, 10, 64)
			out[i] += n
		}
	}
	return out
}
