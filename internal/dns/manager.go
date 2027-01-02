package dns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/supervise"
)

// Processes starts and stops Knot, which has its own user and limits.
type Processes interface {
	// PrepareDNS makes an empty directory for a server, in place of one with the same name.
	PrepareDNS(name string) error
	StartDNS(name, instance string, memory int) error
	StopDNS(name string) error
	RunningDNS() ([]string, error)
}

// Net is the part of netif.Backend for service addresses.
type Net interface {
	Links() ([]netif.Link, error)
	Create(name, kind string) error
	Delete(name string) error
	SetInstance(name, instance string) error
	SetUp(name string, up bool) error
	AddAddress(name string, a netip.Prefix) error
	DelAddress(name string, a netip.Prefix) error
}

// Manager runs the servers.
type Manager struct {
	Dir string // for the files of the servers, in memory: there are keys among them
	// Contents is where the contents of zones are kept.
	Contents  string
	Temp      string // for files that are needed for a moment
	Groups    string // cgroups, "" if there are none
	Log       *slog.Logger
	Parts     *supervise.Supervisor
	Processes Processes
	Net       Net
	// ClockProblem returns why signatures could have a wrong time, or "".
	ClockProblem func() string
	// Saved, if set, is called after the contents of a zone have changed.
	Saved func()

	editing sync.Mutex // one change of contents at a time

	mu      sync.Mutex
	known   bool // Configure was called
	want    []Server
	runners map[string]*runner
	current map[Stored]*Version // nil: there are no contents
	hurt    map[Stored]bool     // the newest file cannot be read
	changed chan struct{}
}

func (m *Manager) signal() chan struct{} {
	if m.changed == nil {
		m.changed = make(chan struct{}, 1)
	}
	return m.changed
}

func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default: // one is waiting already
	}
}

// Configure sets which servers there are.
func (m *Manager) Configure(servers []Server) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.known && reflect.DeepEqual(m.want, servers) {
		return
	}
	m.known, m.want = true, servers
	m.current = nil // somebody may have repaired the files
	poke(m.signal())
}

// Run starts and stops servers until ctx ends. Then they go on without it, so that
// nobody notices when the daemon starts again.
func (m *Manager) Run(ctx context.Context) error {
	m.mu.Lock()
	changed, old := m.signal(), m.runners
	m.runners = map[string]*runner{}
	if m.known {
		poke(changed)
	}
	m.mu.Unlock()
	for _, r := range old {
		r.handle.Stop()
	}
	var again <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-again:
		}
		again = nil
		if err := m.reconcile(ctx); err != nil {
			// The servers that are wanted run nevertheless.
			m.Log.Error("cannot remove what earlier DNS servers have left", "error", err)
			again = time.After(maxPause)
		}
	}
}

func (m *Manager) reconcile(ctx context.Context) error {
	m.mu.Lock()
	want := m.want
	m.mu.Unlock()
	wanted := map[string]bool{}
	for _, s := range want {
		wanted[s.Name] = true
	}
	for name, r := range m.copyRunners() {
		if !wanted[name] {
			r.handle.Stop()
			m.mu.Lock()
			delete(m.runners, name)
			m.mu.Unlock()
		}
	}
	// Also what an earlier daemon has left.
	err := m.clean(wanted)
	for _, s := range want {
		m.mu.Lock()
		r := m.runners[s.Name]
		if r == nil {
			r = &runner{m: m, name: s.Name, wake: make(chan struct{}, 1), server: s, status: ServerStatus{State: Starting, Since: time.Now()}}
			r.handle = m.Parts.Go(ctx, supervise.Part{Name: Device(s.Name), Help: "Health check of the DNS server " + s.Name, Run: supervise.Loop(r.run)})
			m.runners[s.Name] = r
		}
		m.mu.Unlock()
		r.mu.Lock()
		r.server = s
		r.mu.Unlock()
		poke(r.wake)
	}
	return err
}

func (m *Manager) copyRunners() map[string]*runner {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]*runner{}
	for k, v := range m.runners {
		out[k] = v
	}
	return out
}

// clean removes everything of servers that nobody wants.
func (m *Manager) clean(wanted map[string]bool) error {
	links, err := m.Net.Links()
	if err != nil {
		return err
	}
	var errs []error
	// The addresses go first, while the server still answers.
	for _, l := range links {
		if name, ok := strings.CutPrefix(l.Name, DevicePrefix); ok && l.Kind == netif.Dummy && !wanted[name] {
			errs = append(errs, m.Net.Delete(l.Name))
		}
	}
	running, err := m.Processes.RunningDNS()
	errs = append(errs, err)
	for _, name := range running {
		if !wanted[name] {
			errs = append(errs, m.Processes.StopDNS(name))
		}
	}
	dirs, _ := os.ReadDir(m.Dir)
	for _, d := range dirs {
		if d.IsDir() && !wanted[d.Name()] {
			errs = append(errs, m.Processes.StopDNS(d.Name()))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) store() store { return store{m.Contents} }

// version returns the newest version of a zone, or nil.
func (m *Manager) version(z Stored) *Version {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.current[z]; ok {
		return v
	}
	var v *Version
	l, good := m.store().versions(z)
	if len(l) > 0 {
		v = &l[0]
	}
	if m.current == nil {
		m.current, m.hurt = map[Stored]*Version{}, map[Stored]bool{}
	}
	files := m.store().files(z)
	m.hurt[z] = len(files) > 0 && (len(good) == 0 || good[0] != files[0])
	m.current[z] = v
	return v
}

// damaged tells whether the newest file of a zone cannot be read.
func (m *Manager) damaged(z Stored) bool {
	m.version(z)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hurt[z]
}

func (m *Manager) configured(z Stored) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.want, func(s Server) bool { return s.Name == z.Server && s.has(z.Zone) })
}

// Put replaces the contents of a zone if they are valid. changed is false if they have
// been there already.
func (m *Manager) Put(ctx context.Context, z Stored, user, text string) (v Version, changed bool, err error) {
	m.editing.Lock()
	defer m.editing.Unlock()
	return m.put(ctx, z, user, text, nil)
}

// put is Put with what was edited since the contents were sent as a whole. The caller holds
// the lock for changes.
func (m *Manager) put(ctx context.Context, z Stored, user, text string, edited []string) (v Version, changed bool, err error) {
	h := sum([]byte(text))
	m.mu.Lock()
	delete(m.current, z) // the file may be damaged since it was read
	r := m.runners[z.Server]
	i := slices.IndexFunc(m.want, func(s Server) bool { return s.Name == z.Server && s.has(z.Zone) })
	if i < 0 {
		m.mu.Unlock()
		return v, false, ErrUnknown
	}
	s := m.want[i]
	m.mu.Unlock()
	if old := m.version(z); old != nil && old.SHA256 == h && slices.Equal(old.Edited, edited) && !m.damaged(z) {
		if r != nil {
			r.again(z.Zone)
		}
		return *old, false, nil
	}
	if err := Check(ctx, m.Temp, z.Zone, text); err != nil {
		return v, false, err
	}
	if err := m.fits(s, z.Zone, text); err != nil {
		return v, false, ContentError{What: err.Error()}
	}
	v = Version{Time: time.Now().UTC().Truncate(time.Second), User: user, SHA256: h, Size: len(text), Edited: edited}
	if err := m.store().add(z, v, text); err != nil {
		return v, false, err
	}
	m.Log.Info("zone has new contents", "server", z.Server, "zone", z.Zone, "user", user, "sha256", h, "edited", strings.Join(edited, ", "))
	m.mu.Lock()
	delete(m.current, z)
	m.mu.Unlock()
	if r != nil {
		poke(r.wake)
	}
	m.saved()
	return v, true, nil
}

// Rollback makes an earlier version the newest one.
func (m *Manager) Rollback(ctx context.Context, z Stored, n int, user string) (Version, bool, error) {
	m.editing.Lock()
	defer m.editing.Unlock()
	v, text, err := m.store().read(z, n)
	if err != nil {
		return Version{}, false, err
	}
	return m.put(ctx, z, user, text, v.Edited)
}

// Text returns the contents of a zone as they were sent: 0 is the newest version.
func (m *Manager) Text(z Stored, n int) (string, error) {
	v, text, err := m.store().read(z, n)
	if n == 0 {
		m.mu.Lock()
		if c := m.current[z]; c != nil && c.SHA256 != v.SHA256 {
			delete(m.current, z) // the file was damaged since it was read
		}
		m.mu.Unlock()
	}
	return text, err
}

// History lists the versions of a zone, the newest first.
func (m *Manager) History(z Stored) ([]Version, error) {
	l, _ := m.store().versions(z)
	if len(l) == 0 {
		return nil, ErrNothing
	}
	return l, nil
}

// Forget removes the contents of a zone that is not configured any more.
func (m *Manager) Forget(z Stored) error {
	m.editing.Lock()
	defer m.editing.Unlock()
	if m.configured(z) {
		return ErrInUse
	}
	m.mu.Lock()
	delete(m.current, z)
	m.mu.Unlock()
	if err := m.store().remove(z); err != nil {
		return err
	}
	m.saved()
	return nil
}

func (m *Manager) saved() {
	if m.Saved != nil {
		m.Saved()
	}
}

// Contents are those of a zone without their text.
type Contents struct {
	Stored
	Version
}

// All returns the newest contents of all zones, also of those that are not configured. If
// they are damaged, there is only the name of the zone.
func (m *Manager) All() (out []Contents, err error) {
	l, err := m.store().all()
	if err != nil {
		return nil, err
	}
	for _, z := range l {
		c := Contents{Stored: z}
		if v := m.version(z); v != nil && !m.damaged(z) {
			c.Version = *v
		}
		out = append(out, c)
	}
	return out, nil
}

// Status returns the state of all servers.
func (m *Manager) Status() Status {
	m.mu.Lock()
	want := m.want
	m.mu.Unlock()
	runners := m.copyRunners()
	out := Status{Servers: []ServerStatus{}, Unused: []Stored{}}
	for _, s := range want {
		st := ServerStatus{State: Starting}
		zones := map[string]zoneState{}
		if r := runners[s.Name]; r != nil {
			r.mu.Lock()
			st = r.status
			for k, v := range r.zones {
				zones[k] = v
			}
			r.mu.Unlock()
		}
		st.Name, st.Instance, st.Zones = s.Name, s.Instance, []ZoneStatus{}
		st.Addresses, st.ServiceAddresses = append([]netip.Addr{}, s.Addresses...), append([]netip.Addr{}, s.Service...)
		for _, z := range s.Zones {
			have := zones[z.Name]
			o := ZoneStatus{Name: z.Name, Contents: m.version(Stored{s.Name, z.Name}), Signed: len(z.Keys) > 0, Problem: have.problem}
			o.Loaded = st.State == Answering && o.Contents != nil && have.misses == 0 && have.loaded == o.Contents.SHA256
			if o.Problem == "" && m.damaged(Stored{s.Name, z.Name}) {
				o.Problem = "the newest contents are damaged on the disk, so these are earlier ones"
				if o.Contents == nil {
					o.Problem = "the contents are damaged on the disk"
				}
			}
			if o.Loaded && o.Signed {
				o.SignaturesUntil = have.until
			}
			for _, k := range z.Keys {
				if ks, err := k.status(z.Name); err == nil {
					o.Keys = append(o.Keys, ks)
				}
			}
			st.Zones = append(st.Zones, o)
		}
		out.Servers = append(out.Servers, st)
	}
	stored, _ := m.store().all() // zones that are configured have their own problem
	for _, z := range stored {
		if !m.configured(z) {
			out.Unused = append(out.Unused, z)
		}
	}
	return out
}

func (s Server) has(zone string) bool {
	return slices.ContainsFunc(s.Zones, func(z Zone) bool { return z.Name == zone })
}

func (s Server) signed() bool {
	return slices.ContainsFunc(s.Zones, func(z Zone) bool { return len(z.Keys) > 0 })
}

func prefixes(l []netip.Addr) (out []netip.Prefix) {
	for _, a := range l {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

// place puts the service addresses on an interface of their own, in the routing
// instance. From there BIRD knows them as connected.
func (m *Manager) place(s Server) error {
	name, want := Device(s.Name), prefixes(s.Service)
	l, err := m.link(name)
	if err != nil {
		return err
	}
	if l == nil {
		if err := m.Net.Create(name, netif.Dummy); err != nil {
			return err
		}
		l = &netif.Link{}
	}
	if l.Instance != s.Instance {
		// The kernel removes IPv6 addresses when it moves an interface.
		if err := m.Net.SetInstance(name, s.Instance); err != nil {
			return err
		}
		l.Addresses = slices.DeleteFunc(l.Addresses, func(a netip.Prefix) bool { return a.Addr().Is6() })
	}
	if !l.Up {
		if err := m.Net.SetUp(name, true); err != nil {
			return err
		}
	}
	var errs []error
	for _, a := range l.Addresses {
		if !slices.Contains(want, a) && !a.Addr().IsLinkLocalUnicast() {
			errs = append(errs, m.Net.DelAddress(name, a))
		}
	}
	for _, a := range want {
		if !slices.Contains(l.Addresses, a) {
			errs = append(errs, m.Net.AddAddress(name, a))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) link(name string) (*netif.Link, error) {
	links, err := m.Net.Links()
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(links, func(l netif.Link) bool { return l.Name == name }); i >= 0 {
		return &links[i], nil
	}
	return nil, nil
}

// withdraw removes the service addresses.
func (m *Manager) withdraw(server string) error {
	l, err := m.link(Device(server))
	if err != nil || l == nil {
		return err
	}
	return m.Net.Delete(l.Name)
}

// outOfMemory tells whether the kernel has ended a server at its limit.
func (m *Manager) outOfMemory(server string) bool {
	if m.Groups == "" {
		return false
	}
	b, _ := os.ReadFile(filepath.Join(m.Groups, Device(server), "memory.events"))
	n := 0
	for l := range strings.Lines(string(b)) {
		_, _ = fmt.Sscanf(l, "oom_kill %d", &n)
	}
	return n > 0
}
