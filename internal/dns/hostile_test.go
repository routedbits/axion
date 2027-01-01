package dns_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/dns"
)

// status returns the numeric part of a line in the status of a process, such as Uid.
func status(t *testing.T, pid int, line string) (n int) {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(l, line+":"); ok {
			_, _ = fmt.Sscan(v, &n)
		}
	}
	return n
}

// TestConnectionsOfStrangers: whoever takes all connections must not make a server that
// works withdraw its address.
func TestConnectionsOfStrangers(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	const service = "192.0.2.71"
	r.Configure([]dns.Server{server("busy", service, dns.Zone{Name: "example.net", Keys: []dns.Key{signer}})})
	r.put("busy", "example.net", contents)
	r.until("is announced", func() bool { return r.Status().Servers[0].Announced })
	connections := make(chan net.Conn, 150)
	for range cap(connections) {
		go func() {
			c, _ := net.DialTimeout("tcp", service+":53", time.Second)
			connections <- c
		}()
	}
	defer func() {
		for range cap(connections) {
			if c := <-connections; c != nil {
				_ = c.Close()
			}
		}
	}()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if s := r.Status().Servers[0]; !s.Announced || s.Failures > 0 || resolve(service, "www.example.net.") != "Success 192.0.2.80" {
			t.Fatalf("%+v", s)
		}
	}
}

// TestOneBrokenZone: the healthy one beside it does not hide it.
func TestOneBrokenZone(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	const service = "192.0.2.72"
	r.Configure([]dns.Server{server("two", service, dns.Zone{Name: "example.net"}, dns.Zone{Name: "example.org"})})
	r.put("two", "example.net", contents)
	r.put("two", "example.org", contents)
	r.until("is announced", func() bool { return r.Status().Servers[0].Announced })
	conf := filepath.Join(r.Dir, "two", "knot.conf")
	if out, err := exec.Command("knotc", "-b", "-f", "-c", conf, "zone-purge", "example.org", "+expire").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	r.until("notices it", func() bool {
		s := r.Status().Servers[0]
		return s.Failures == 1 && strings.Contains(s.Problem, "example.org")
	})
	r.until("repairs it", func() bool { s := r.Status().Servers[0]; return s.State == dns.Answering && s.Zones[1].Loaded })
}

// TestServersAreStrangersToEachOther, and nothing of one stays when it ends.
func TestServersAreStrangersToEachOther(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.Configure([]dns.Server{server("a", "192.0.2.73", dns.Zone{Name: "example.net", Keys: []dns.Key{signer}}), server("b", "192.0.2.74", dns.Zone{Name: "example.net"})})
	r.put("a", "example.net", contents)
	r.put("b", "example.net", contents)
	r.until("both answer", func() bool {
		s := r.Status().Servers
		return s[0].State == dns.Answering && s[1].State == dns.Answering
	})
	a, b := r.processOf("a"), r.processOf("b")
	uid, gid := uint32(status(t, b, "Uid")), uint32(status(t, b, "Gid"))
	as := func(name string, args ...string) *exec.Cmd {
		c := exec.Command(name, args...)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
		return c
	}
	for _, f := range []string{"knot.conf", "example.net.zone", "state/keys/data.mdb"} {
		if as("cat", filepath.Join(r.Dir, "a", f)).Run() == nil {
			t.Errorf("b can read %s of a", f)
		}
	}
	if l, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", b)); err != nil || !regexp.MustCompile(`(?m)^Max processes +128 +128 `).Match(l) {
		t.Errorf("b can use up all processes: %v\n%s", err, l)
	}
	if as("kill", fmt.Sprint(a)).Run() == nil {
		t.Error("b can end a")
	}
	// What somebody has left behind who took over b.
	left := as("sh", "-c", "mkdir -m 700 "+filepath.Join(r.Dir, "b/state/x")+" && touch "+filepath.Join(r.Dir, "b/state/x/y")+" && exec sleep 100")
	if err := left.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- left.Wait() }()
	r.Configure([]dns.Server{server("a", "192.0.2.73", dns.Zone{Name: "example.net", Keys: []dns.Key{signer}})})
	r.until("b is gone", func() bool { return len(globs(r.Dir+"/b")) == 0 })
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		_ = left.Process.Kill()
		t.Error("a process of b goes on")
	}
}

// stubborn cannot stop one server.
type stubborn struct {
	dns.Processes
	name string
}

func (s stubborn) StopDNS(name string) error {
	if name == s.name {
		return errors.New("it does not end")
	}
	return s.Processes.StopDNS(name)
}

func (s stubborn) RunningDNS() ([]string, error) {
	l, err := s.Processes.RunningDNS()
	return append(l, s.name), err
}

func TestLeftoversDoNotStopOthers(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.Processes = stubborn{r.root, "old"}
	r.Configure([]dns.Server{server("new", "192.0.2.75", dns.Zone{Name: "example.net"})})
	r.put("new", "example.net", contents)
	r.until("answers", func() bool { return r.Status().Servers[0].State == dns.Answering })
}

// TestDamagedContents: an earlier version is better than nothing, and the same contents
// again repair it.
func TestDamagedContents(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.Configure([]dns.Server{server("hurt", "192.0.2.76", dns.Zone{Name: "example.net"})})
	second := strings.ReplaceAll(contents, "192.0.2.80", "192.0.2.81")
	r.put("hurt", "example.net", contents)
	r.put("hurt", "example.net", second)
	r.until("answers", func() bool { return resolve("192.0.2.76", "www.example.net.") == "Success 192.0.2.81" })
	files := globs(r.Contents + "/hurt/example.net/*")
	b, err := os.ReadFile(files[1])
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-6] ^= 1
	if err := os.WriteFile(files[1], b, 0o600); err != nil {
		t.Fatal(err)
	}
	r.end()
	r.Configure(nil)
	r.Configure([]dns.Server{server("hurt", "192.0.2.76", dns.Zone{Name: "example.net"})})
	if err := syscall.Kill(r.process(), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	r.start()
	has := func(text string) func() bool {
		return func() bool {
			z := r.Status().Servers[0].Zones[0]
			return z.Loaded && z.Contents.SHA256 == fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
		}
	}
	r.until("answers with the earlier version", has(contents))
	if p := r.Status().Servers[0].Zones[0].Problem; !strings.Contains(p, "damaged") {
		t.Errorf("problem: %q", p)
	}
	r.put("hurt", "example.net", second)
	r.until("is repaired", has(second))
}

// TestHowLongItAnswers: a new daemon knows when a server was started.
func TestHowLongItAnswers(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.Configure([]dns.Server{server("old", "192.0.2.77", dns.Zone{Name: "example.net"})})
	r.put("old", "example.net", contents)
	r.until("answers", func() bool { return r.Status().Servers[0].State == dns.Answering })
	time.Sleep(1500 * time.Millisecond)
	r.replaceDaemon(server("old", "192.0.2.77", dns.Zone{Name: "example.net"}))
	r.until("is taken over", func() bool { return r.Status().Servers[0].State == dns.Answering })
	if d := time.Since(r.Status().Servers[0].Since); d < 1400*time.Millisecond {
		t.Errorf("answering for %v", d)
	}
}

// TestTooManyRecordsOfAName: names with too many records take Knot minutes.
func TestTooManyRecordsOfAName(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.Configure([]dns.Server{server("many", "192.0.2.78", dns.Zone{Name: "example.net"})})
	var b bytes.Buffer
	b.WriteString(contents)
	for i := range 2000 {
		fmt.Fprintf(&b, "many A 10.0.%d.%d\n", i/256, i%256)
	}
	if _, _, err := r.Put(t.Context(), dns.Stored{Server: "many", Zone: "example.net"}, "jo", b.String()); err == nil || !strings.Contains(err.Error(), "line 1006: more than 1000 records") {
		t.Error(err)
	}
}

// bulk returns contents with n records of one shape.
func bulk(shape string, n int) string {
	var b strings.Builder
	b.WriteString(contents)
	for i := range n {
		switch shape {
		case "names":
			fmt.Fprintf(&b, "n%x A 10.0.%d.%d\n", i, i/256%256, i%256)
		case "types":
			fmt.Fprintf(&b, "%s\n", []string{fmt.Sprintf("n%x A 10.0.0.1", i), "\tTXT a", "\tMX 1 a", "\tAAAA ::1", "\tRP a a"}[i%5])
		case "deep": // as in reverse zones of IPv6
			fmt.Fprintf(&b, "%s A 10.0.0.1\n", strings.Join(strings.Split(fmt.Sprintf("%032b", bits.Reverse32(uint32(i))), ""), "."))
		}
	}
	return b.String()
}

// TestLargeZones: whatever is accepted also works within the limit for memory, also while
// it is replaced. What is not accepted changes nothing.
func TestLargeZones(t *testing.T) {
	t.Parallel()
	for i, tt := range []struct {
		shape string
		n     int
		zone  dns.Zone
	}{
		{"names", 12000, dns.Zone{}},
		{"names", 6400, dns.Zone{Keys: []dns.Key{signer}}},
		{"types", 12000, dns.Zone{Keys: []dns.Key{signer}}},
		{"deep", 2000, dns.Zone{Keys: []dns.Key{signer}, NSEC3: true}},
		{"names", 3700, dns.Zone{Keys: []dns.Key{signer}, NSEC3: true}},
	} {
		t.Run(fmt.Sprintf("%s-%d-%v", tt.shape, len(tt.zone.Keys), tt.zone.NSEC3), func(t *testing.T) {
			t.Parallel()
			r := newRouter(t)
			tt.zone.Name = "example.net"
			name := fmt.Sprintf("big%d", i)
			s := server(name, fmt.Sprintf("192.0.2.%d", 90+i), tt.zone)
			s.Memory = 32
			text := bulk(tt.shape, tt.n)
			need := dns.Memory(t, s, text)
			if need > s.Memory || need < s.Memory*3/4 {
				t.Errorf("estimated %d MB, so this tests something else than the limit", need)
			}
			r.Configure([]dns.Server{s})
			r.put(name, "example.net", text)
			loaded := func() bool { return r.Status().Servers[0].Zones[0].Loaded }
			r.until("is loaded", loaded)
			r.put(name, "example.net", strings.ReplaceAll(text, "10.0.", "10.1."))
			r.until("is replaced", loaded)
			if used := status(t, r.process(), "VmHWM") >> 10; used > s.Memory || used < need/4 {
				t.Errorf("estimated %d MB, used %d", need, used)
			} else {
				t.Logf("estimated %d MB, used %d", need, used)
			}
			if _, _, err := r.Put(t.Context(), dns.Stored{Server: name, Zone: "example.net"}, "jo", bulk(tt.shape, tt.n*2)); err == nil || !strings.Contains(err.Error(), "its memory-limit is 32") {
				t.Error(err)
			}
			if !loaded() {
				t.Error("the old contents are gone")
			}
			s.Memory = 24
			if err := r.Fits([]dns.Server{s}); err == nil {
				t.Error("a smaller limit is accepted")
			}
			r.Configure([]dns.Server{s}) // as after an automatic rollback
			if err := r.Fits([]dns.Server{s}); err != nil {
				t.Errorf("prevents other changes: %v", err)
			}
		})
	}
}

// TestSlowZone: signing takes longer than the rest of a start may.
func TestSlowZone(t *testing.T) {
	dns.SetLoadTime(t, 500*time.Millisecond)
	r := newRouter(t)
	r.Configure([]dns.Server{server("slow", "192.0.2.80", dns.Zone{Name: "example.net", Keys: []dns.Key{{Name: "rsa", Algorithm: "rsasha256", Role: dns.CSK, Private: rsaKey(t)}}})})
	r.put("slow", "example.net", contents)
	r.until("is announced", func() bool { return r.Status().Servers[0].Announced })
	r.put("slow", "example.net", bulk("names", 500))
	begin := time.Now()
	r.until("has the large zone", func() bool { return r.Status().Servers[0].Zones[0].Loaded })
	t.Logf("signed in %v", time.Since(begin))
	if err := syscall.Kill(r.process(), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	r.until("starts with the large zone", func() bool {
		s := r.Status().Servers[0]
		return s.State == dns.Answering && s.Zones[0].Loaded && s.Failures == 1
	})
}

// TestTooLargeAlready: if a server has more than its limit allows, as after an automatic
// rollback, it still takes what does not make that worse.
func TestTooLargeAlready(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	zones := []dns.Zone{{Name: "example.net", Keys: []dns.Key{signer}}, {Name: "example.org", Keys: []dns.Key{signer}}}
	s := server("full", "192.0.2.81", zones...)
	r.Configure([]dns.Server{s})
	r.put("full", "example.net", bulk("names", 4000))
	r.put("full", "example.org", contents+"more A 192.0.2.1\n")
	s.Memory = 20
	r.Configure([]dns.Server{s})
	if _, _, err := r.Put(t.Context(), dns.Stored{Server: "full", Zone: "example.org"}, "jo", bulk("names", 1000)); err == nil || !strings.Contains(err.Error(), "its memory-limit is 20") {
		t.Errorf("more than before: %v", err)
	}
	r.put("full", "example.org", contents)
	r.put("full", "example.net", bulk("names", 3500))
	less := s
	less.Zones = zones[:1]
	if err := r.Fits([]dns.Server{less}); err != nil {
		t.Errorf("a zone less: %v", err)
	}
}

// replaceDaemon lets another daemon take over the servers.
func (r *router) replaceDaemon(servers ...dns.Server) {
	r.end()
	r.Manager = &dns.Manager{Dir: r.Dir, Contents: r.Contents, Temp: r.Temp, Processes: r.root, Net: r.Net, Log: r.Log, ClockProblem: r.ClockProblem}
	r.Configure(servers)
	r.start()
}

// TestNewDaemonWhileLoading: a server that is not ready is neither announced nor ended
// because the daemon starts again.
func TestNewDaemonWhileLoading(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	s := server("slow", "192.0.2.82", dns.Zone{Name: "example.net", Keys: []dns.Key{{Name: "rsa", Algorithm: "rsasha256", Role: dns.CSK, Private: rsaKey(t)}}})
	r.Configure([]dns.Server{s})
	r.put("slow", "example.net", bulk("names", 1500))
	r.until("runs", func() bool { return r.process() != 0 })
	time.Sleep(200 * time.Millisecond)
	pid := r.process()
	r.replaceDaemon(s)
	r.until("is announced", func() bool { return r.Status().Servers[0].Announced || r.Status().Servers[0].Failures > 0 })
	if got := resolve("192.0.2.82", "www.example.net."); got != "Success 192.0.2.80" || r.process() != pid || r.Status().Servers[0].Failures != 0 {
		t.Errorf("announced with %s, process %d became %d, %+v", got, pid, r.process(), r.Status().Servers[0])
	}
}

// TestNewDaemonWithoutAnswer: the address stays while a server is slow to answer a new
// daemon.
func TestNewDaemonWithoutAnswer(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	s := server("calm", "192.0.2.83", dns.Zone{Name: "example.net"})
	r.Configure([]dns.Server{s})
	r.put("calm", "example.net", contents)
	r.until("is announced", func() bool { return r.Status().Servers[0].Announced })
	before, err := net.InterfaceByName("dns-calm")
	if err != nil {
		t.Fatal(err)
	}
	pid := r.process()
	_ = syscall.Kill(pid, syscall.SIGSTOP)
	r.replaceDaemon(s)
	time.Sleep(4 * time.Second)
	_ = syscall.Kill(pid, syscall.SIGCONT)
	r.until("is loaded", func() bool { return r.Status().Servers[0].Zones[0].Loaded })
	if i, err := net.InterfaceByName("dns-calm"); err != nil || i.Index != before.Index || r.process() != pid {
		t.Errorf("interface %+v, %v, process %d became %d", i, err, pid, r.process())
	}
}
