package dns

import (
	"errors"
	"fmt"
	"hash/maphash"
	"maps"
	"math"
	"reflect"
	"slices"
	"strings"
	"time"
)

// size is what a zone consists of, as far as it matters for how much memory and time it
// needs.
type size struct {
	names   int // also those that exist only because of others below
	sets    int // records with the same name and type
	records int
	bytes   int // of all names and data, without compression
	owners  int // bytes of names alone
}

const (
	// baseMemory is what a server needs without zones, with connections of strangers.
	baseMemory = 16 << 20
	// Bytes for each of these in Knot 3.6, measured with a margin.
	nameMemory   = 290
	setMemory    = 90
	recordMemory = 30
	signMemory   = 250 // and what the signature has
	nsec3Memory  = 800
)

// loadTime is for everything but signing. Tests change it.
var loadTime = 30 * time.Second

// signature returns how many bytes one of a key has, and how long a slow processor needs
// for it: twenty times longer than a usual one.
func (k Key) signature() (bytes int, t time.Duration) {
	switch k.Algorithm {
	case "ecdsap384sha384":
		return 96, 20 * time.Millisecond
	case "rsasha256":
		bits := 4096
		if p, err := k.signer(); err == nil {
			if r, ok := p.Public().(interface{ Size() int }); ok {
				bits = 8 * r.Size()
			}
		}
		return bits / 8, time.Duration(float64(25*time.Millisecond) * math.Pow(float64(bits)/2048, 3))
	}
	return 64, time.Millisecond
}

// cost returns the memory for one copy of a zone, and how long loading may take.
func (z Zone) cost(s size) (bytes int, t time.Duration) {
	bytes, t = s.names*nameMemory+s.owners+s.sets*setMemory+s.records*recordMemory+s.bytes, loadTime
	if len(z.Keys) == 0 {
		return bytes, t
	}
	more := s.names
	if z.NSEC3 {
		bytes += s.names * nsec3Memory
	}
	for _, k := range z.Keys {
		if k.PublishOnly || k.Role == KSK {
			continue
		}
		n, each := k.signature()
		bytes += (s.sets+more)*(signMemory+2*n) + 2*s.owners
		t += time.Duration(s.sets+more) * each
	}
	return bytes, t
}

// memory returns what a server may need at its worst, in MiB: while it loads new contents
// of its largest zone, it has both.
func (s Server) memory(sizes map[string]size) int {
	all, largest := baseMemory, 0
	for _, z := range s.Zones {
		n, _ := z.cost(sizes[z.Name])
		all, largest = all+n, max(largest, n)
	}
	return (all + largest + 1<<20 - 1) >> 20
}

// fits tells whether a server can have a text for one of its zones, next to what is stored
// for the others. What is not worse than now is always possible: the limit may be lower
// than it was when that was accepted.
func (m *Manager) fits(s Server, zone, text string) error {
	now, err := m.sizes(s)
	if err != nil {
		return err
	}
	next := maps.Clone(now)
	if next[zone], err = check(zone, text); err != nil {
		return err
	}
	if need := s.memory(next); need > max(s.Memory, s.memory(now)) {
		return s.tooSmall(need)
	}
	return nil
}

func (s Server) tooSmall(need int) error {
	return fmt.Errorf("server %s needs up to %d MB for the contents of its zones, and its memory-limit is %d", s.Name, need, s.Memory)
}

// sizes returns those of the contents that are stored for a server.
func (m *Manager) sizes(s Server) (map[string]size, error) {
	out := map[string]size{}
	for _, z := range s.Zones {
		_, text, err := m.store().read(Stored{s.Name, z.Name}, 0)
		if errors.Is(err, ErrNothing) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n, err := check(z.Name, text); err == nil { // it was valid for an earlier version of this program
			out[z.Name] = n
		}
	}
	return out, nil
}

// Fits tells whether servers can have the contents that are stored for them. Those that do
// not get worse are left out: whatever is wrong with them must not prevent other changes.
func (m *Manager) Fits(servers []Server) error {
	m.mu.Lock()
	running := m.want
	m.mu.Unlock()
	var errs []error
	for _, s := range servers {
		i := slices.IndexFunc(running, func(o Server) bool { return o.Name == s.Name })
		if i >= 0 && reflect.DeepEqual(running[i], s) {
			continue
		}
		sizes, err := m.sizes(s)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		need, limit := s.memory(sizes), s.Memory
		if need > limit && i >= 0 && limit >= running[i].Memory {
			if now, err := m.sizes(running[i]); err == nil {
				limit = max(limit, running[i].memory(now))
			}
		}
		if need > limit {
			errs = append(errs, s.tooSmall(need))
		}
	}
	return errors.Join(errs...)
}

// counter finds the size of a zone. To save memory, it knows names only by a hash.
type counter struct {
	size
	seed  maphash.Seed
	names map[uint64]bool
	sets  map[uint64]int
}

func newCounter() *counter {
	return &counter{seed: maphash.MakeSeed(), names: map[uint64]bool{}, sets: map[uint64]int{}}
}

// add counts a record. Errors are about what Knot would take minutes for, or what the
// daemon would need too much memory for.
func (c *counter) add(owner, apex, origin []string, kind string, words []string) error {
	for i := 0; i+len(apex) <= len(owner); i++ {
		h := maphash.String(c.seed, wire(owner[i:]))
		if c.names[h] {
			break // and so are those above
		}
		c.names[h] = true
		c.size.names++
		c.owners += wireSize(owner[i:])
	}
	if c.size.names > maxNames {
		return fmt.Errorf("more than %d names", maxNames)
	}
	h := maphash.String(c.seed, wire(owner)+kind)
	if c.sets[h]++; c.sets[h] == 1 {
		c.size.sets++
	} else if c.sets[h] > maxSet {
		return fmt.Errorf("more than %d records with the same name and type", maxSet)
	}
	c.records++
	for _, w := range words {
		c.bytes += len(w) + 1
		// A relative name gets longer. A number may be one.
		if !nameless[kind] && !strings.HasSuffix(w, ".") {
			c.bytes += wireSize(origin)
		}
	}
	return nil
}

// nameless are types without names in their data.
var nameless = map[string]bool{"A": true, "AAAA": true, "TXT": true, "DS": true, "CAA": true, "TLSA": true, "SSHFP": true, "SMIMEA": true, "OPENPGPKEY": true, "CERT": true, "HINFO": true, "LOC": true, "URI": true}

// wire returns a name as it is in packets, where nothing else looks the same.
func wire(labels []string) string {
	var b strings.Builder
	for _, l := range labels {
		b.WriteByte(byte(len(l))) //nolint:gosec // up to 63
		b.WriteString(l)
	}
	b.WriteByte(0)
	return b.String()
}

func wireSize(labels []string) int {
	n := 1
	for _, l := range labels {
		n += len(l) + 1
	}
	return n
}
