// Package cpu tells what the processors do, and which processes use them.
package cpu

import (
	"cmp"
	"context"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	interval    = 5 * time.Second
	window      = time.Second // to measure processes over
	ticksPerSec = 100         // USER_HZ, the same on all platforms
)

// Split divides the time of a processor by what it did.
type Split struct {
	Programs float64 `json:"programs"`
	Kernel   float64 `json:"kernel"`
	Packets  float64 `json:"packets"` // softirq: nearly all of it is forwarding
	Disk     float64 `json:"disk"`    // idle, but somebody waits for a disk
	Stolen   float64 `json:"stolen"`  // the hypervisor gave it to other machines
	Idle     float64 `json:"idle"`
}

// Busy is the time that was not free for others.
func (s Split) Busy() float64 { return s.Programs + s.Kernel + s.Packets + s.Stolen }

func (s Split) total() float64 { return s.Busy() + s.Disk + s.Idle }

// combine returns a*s + b*o.
func (s Split) combine(a float64, o Split, b float64) Split {
	return Split{
		Programs: a*s.Programs + b*o.Programs, Kernel: a*s.Kernel + b*o.Kernel, Packets: a*s.Packets + b*o.Packets,
		Disk: a*s.Disk + b*o.Disk, Stolen: a*s.Stolen + b*o.Stolen, Idle: a*s.Idle + b*o.Idle,
	}
}

// Processor is one of them, or all together. The averages are in percent.
type Processor struct {
	Name           string `json:"name"` // its number, or "all"
	Now            Split  `json:"now_percent"`
	Minute         Split  `json:"minute_percent"`
	FiveMinutes    Split  `json:"five_minutes_percent"`
	FifteenMinutes Split  `json:"fifteen_minutes_percent"`
	Seconds        Split  `json:"total_seconds"` // since the machine started

	since time.Time // of the first reading
}

// Usage describes all processors.
type Usage struct {
	// Host is set in a container, which sees the processors of its host.
	Host       bool        `json:"host"`
	Load       [3]float64  `json:"load"` // over 1, 5 and 15 minutes
	All        Processor   `json:"all"`
	Processors []Processor `json:"processors"`
}

// Process is a program, or a thread of the kernel.
type Process struct {
	PID     int     `json:"pid"`
	Name    string  `json:"name"`
	User    string  `json:"user"`
	Kernel  bool    `json:"kernel"`
	Percent float64 `json:"cpu_percent"` // of one processor
	Seconds float64 `json:"cpu_seconds"`
	Memory  int64   `json:"memory_bytes"`
	Swapped int64   `json:"swapped_bytes"`
	Uptime  int64   `json:"uptime_seconds"`
}

// Meter watches the processors. It remembers averages only, so that it always
// needs the same little memory.
type Meter struct {
	Proc      string // /proc
	Container bool

	mu    sync.Mutex
	last  time.Time
	state []Processor // all of them together first
}

// Run measures until ctx ends.
func (m *Meter) Run(ctx context.Context) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		m.measure(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Meter) measure(now time.Time) {
	b, err := os.ReadFile(filepath.Join(m.Proc, "stat"))
	if err != nil {
		return // it is always there
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	passed := now.Sub(m.last).Seconds()
	m.last = now
	var state []Processor
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) < 9 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		var v [8]float64 // guests are part of programs
		for i := range v {
			v[i], _ = strconv.ParseFloat(f[i+1], 64)
			v[i] /= ticksPerSec
		}
		p := Processor{Name: strings.Clone(cmp.Or(strings.TrimPrefix(f[0], "cpu"), "all")), since: now} // does not keep the whole file
		if i := slices.IndexFunc(m.state, func(x Processor) bool { return x.Name == p.Name }); i >= 0 {
			p = m.state[i]
		}
		old := p.Seconds
		// The kernel may correct some of the numbers downwards, but a counter in
		// metrics must never fall.
		p.Seconds = Split{
			Programs: max(old.Programs, v[0]+v[1]), Kernel: max(old.Kernel, v[2]+v[5]), Idle: max(old.Idle, v[3]),
			Disk: max(old.Disk, v[4]), Packets: max(old.Packets, v[6]), Stolen: max(old.Stolen, v[7]),
		}
		d, all := p.Seconds.combine(1, old, -1), now.Sub(p.since).Seconds()
		if sum := d.total(); sum > 0 && passed > 0 && old.total() > 0 {
			p.Now = d.combine(100/sum, Split{}, 0)
			for _, x := range []struct {
				avg *Split
				d   time.Duration
			}{{&p.Minute, time.Minute}, {&p.FiveMinutes, 5 * time.Minute}, {&p.FifteenMinutes, 15 * time.Minute}} {
				// Like the load of the kernel, but right from the start: until so
				// much time has passed, it is the average of all there is.
				share := max(1-math.Exp(-passed/x.d.Seconds()), min(passed/all, 1))
				*x.avg = p.Now.combine(share, *x.avg, 1-share)
			}
		}
		state = append(state, p)
	}
	m.state = state
}

// Usage returns what the processors do.
func (m *Meter) Usage() Usage {
	u := Usage{Host: m.Container, Processors: []Processor{}}
	b, _ := os.ReadFile(filepath.Join(m.Proc, "loadavg")) // always there
	for i, f := range strings.Fields(string(b)) {
		if i < len(u.Load) {
			u.Load[i], _ = strconv.ParseFloat(f, 64)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.state) > 0 {
		u.All, u.Processors = m.state[0], append(u.Processors, m.state[1:]...)
	}
	return u
}

// Processes lists all processes, the busiest first. It takes a second, in which it
// measures them.
func (m *Meter) Processes(ctx context.Context) ([]Process, error) {
	before, at := map[int]Process{}, time.Now()
	first, err := m.read(false)
	if err != nil {
		return nil, err
	}
	for _, p := range first {
		before[p.PID] = p
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(window):
	}
	out, err := m.read(true)
	passed := time.Since(at).Seconds()
	for i := range out {
		p := &out[i]
		if old, ok := before[p.PID]; ok && p.Seconds >= old.Seconds {
			p.Percent = 100 * (p.Seconds - old.Seconds) / passed
		}
	}
	slices.SortFunc(out, func(a, b Process) int {
		return cmp.Or(cmp.Compare(b.Percent, a.Percent), cmp.Compare(b.Seconds, a.Seconds), cmp.Compare(a.PID, b.PID))
	})
	return out, err
}

// read lists the processes. details are what takes more work.
func (m *Meter) read(details bool) ([]Process, error) {
	dirs, err := os.ReadDir(m.Proc)
	if err != nil {
		return nil, err
	}
	b, _ := os.ReadFile(filepath.Join(m.Proc, "uptime")) // always there
	val, _, _ := strings.Cut(string(b), " ")
	now, _ := strconv.ParseFloat(val, 64)
	users := map[string]string{}
	out := []Process{}
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(filepath.Join(m.Proc, d.Name(), "stat"))
		if err != nil {
			continue // it has ended
		}
		// The name may contain anything, also spaces and parentheses.
		s := string(stat)
		open, end := strings.Index(s, "("), strings.LastIndex(s, ")")
		if open < 0 || end < open {
			continue
		}
		f := strings.Fields(s[end+1:])
		if len(f) < 20 {
			continue
		}
		number := func(i int) float64 { v, _ := strconv.ParseFloat(f[i], 64); return v }
		p := Process{
			PID: pid, Name: s[open+1 : end], Seconds: (number(11) + number(12)) / ticksPerSec,
			Kernel: pid == 2 || f[1] == "2", // children of kthreadd
			Uptime: int64(max(now-number(19)/ticksPerSec, 0)),
		}
		if m.Container {
			p.Kernel = false // it does not see them
		}
		if details {
			m.details(&p, users)
		}
		out = append(out, p)
	}
	return out, nil
}

func (m *Meter) details(p *Process, users map[string]string) {
	status, _ := os.ReadFile(filepath.Join(m.Proc, strconv.Itoa(p.PID), "status")) // it may have ended
	for l := range strings.Lines(string(status)) {
		key, val, _ := strings.Cut(l, ":")
		f := strings.Fields(val)
		if len(f) == 0 {
			continue
		}
		kib, _ := strconv.ParseInt(f[0], 10, 64)
		switch key {
		case "Uid":
			if _, known := users[f[0]]; !known {
				users[f[0]] = f[0]
				if u, err := user.LookupId(f[0]); err == nil {
					users[f[0]] = u.Username
				}
			}
			p.User = users[f[0]]
		case "VmRSS":
			p.Memory = kib << 10
		case "VmSwap":
			p.Swapped = kib << 10
		}
	}
}
