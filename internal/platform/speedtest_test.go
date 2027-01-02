package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/speedtest"
)

func needIperf(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/usr/bin/iperf3"); err != nil {
		t.Skip("needs iperf3")
	}
}

// speedServer starts an iperf3 server and returns its port.
func speedServer(t *testing.T) int {
	t.Helper()
	needIperf(t)
	problem := ""
	for range 5 { // somebody else may take the port before iperf3 does
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		var errs strings.Builder
		cmd := exec.Command("/usr/bin/iperf3", "--server", "--port", strconv.Itoa(port), "--forceflush")
		cmd.Stderr = &errs
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAtLeast(out, make([]byte, 1000), 50); err != nil { // that it listens
			problem = fmt.Sprintf("%v, %v: %s", err, cmd.Wait(), errs.String())
			continue
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		go func() { _, _ = io.Copy(io.Discard, out) }()
		return port
	}
	t.Fatalf("iperf3 does not listen: %s", problem)
	return 0
}

func TestSpeedTest(t *testing.T) {
	port := speedServer(t)
	root := &Root{Tester: &syscall.Credential{Uid: 65534, Gid: 65534}}
	m := &Machine{System: root}
	test := func(ctx context.Context, o speedtest.Options) (all []speedtest.Result, err error) {
		o.Target, o.Port = netip.MustParseAddr("127.0.0.1"), port
		err = m.SpeedTest(ctx, o, func(r speedtest.Result) error { all = append(all, r); return nil })
		return all, err
	}
	for _, x := range []struct {
		name           string
		o              speedtest.Options
		sent, received bool
	}{
		{"tcp", speedtest.Options{Streams: 2}, true, false},
		{"reverse", speedtest.Options{Reverse: true}, false, true},
		{"both", speedtest.Options{Both: true, Streams: speedtest.MaxStreams}, true, true},
		{"udp", speedtest.Options{UDP: true}, true, false},
		{"udp reverse", speedtest.Options{UDP: true, Reverse: true, Streams: 2}, false, true},
		{"udp both", speedtest.Options{UDP: true, Both: true}, true, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			x.o.Duration, x.o.Bitrate = 1, 8_000_000
			all, err := test(t.Context(), x.o)
			if err != nil || len(all) < 2 || !all[len(all)-1].Summary {
				t.Fatalf("%+v, %v", all, err)
			}
			for _, r := range all {
				if (r.Sent != nil) != x.sent || (r.Received != nil) != x.received {
					t.Fatalf("wrong directions: %+v", r)
				}
			}
			last := all[len(all)-1]
			for _, d := range []*speedtest.Transfer{last.Sent, last.Received} {
				if d == nil {
					continue
				}
				if d.BitsPerSecond < 4e6 || d.BitsPerSecond > 16e6 {
					t.Errorf("%.0f bits per second", d.BitsPerSecond)
				}
				if x.o.UDP != (d.Lost != nil && d.JitterMS != nil && d.Packets > 0) || x.o.UDP == (d.Retransmits != nil) {
					t.Errorf("%+v", d)
				}
			}
		})
	}

	// It has no rights and no more than its share, and nothing of it stays.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := test(ctx, speedtest.Options{Duration: 20, Bitrate: 1_000_000})
		done <- err
	}()
	status := ""
	for end := time.Now().Add(10 * time.Second); status == "" && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		pids, _ := exec.Command("pidof", "iperf3").Output()
		for _, pid := range strings.Fields(string(pids)) {
			b, _ := os.ReadFile("/proc/" + pid + "/status")
			if strings.Contains(string(b), "Uid:\t65534\t65534\t65534") {
				status = string(b)
			}
		}
	}
	if !strings.Contains(status, "CapEff:\t0000000000000000") || !strings.Contains(status, "CapPrm:\t0000000000000000") {
		t.Errorf("status:\n%s", status)
	}
	if _, err := test(t.Context(), speedtest.Options{}); !errors.Is(err, speedtest.ErrBusy) {
		t.Errorf("a second test: %v", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("it does not end")
	}
	if !root.testing.TryLock() {
		t.Error("the next test cannot start")
	}
}

func TestSpeedTestIsNeverRoot(t *testing.T) {
	o := speedtest.Options{Target: netip.MustParseAddr("192.0.2.1")}
	for _, c := range []*syscall.Credential{nil, {}, {Uid: 5}} {
		if err := (&Root{Tester: c}).RunSpeedTest(t.Context(), o, io.Discard); err == nil {
			t.Errorf("%+v", c)
		}
	}
	if err := (&Root{}).RunSpeedTest(t.Context(), speedtest.Options{}, io.Discard); err == nil || !strings.Contains(err.Error(), "cannot be tested") {
		t.Errorf("%v", err)
	}
}

// TestSpeedServer measures one with the other, and has clients that ask for too much.
func TestSpeedServer(t *testing.T) {
	needIperf(t)
	root := &Root{Tester: &syscall.Credential{Uid: 65534, Gid: 65534}}
	s := &speedtest.Server{Start: root.RunSpeedServer, Log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the server does not end")
		}
	}()
	s.Configure(&speedtest.ServerOptions{Port: 15201, MaxDuration: 3, Bitrate: 100_000_000})
	listening := func() bool {
		c, err := net.DialTimeout("tcp", "[::1]:15201", time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %+v", what, s.Status())
			}
		}
	}
	m := &Machine{System: root}
	test := func(o speedtest.Options) error {
		o.Target, o.Port = netip.MustParseAddr("127.0.0.1"), 15201
		return m.SpeedTest(t.Context(), o, func(speedtest.Result) error { return nil })
	}
	o := speedtest.Options{Duration: 1, Streams: speedtest.MaxStreams, Both: true, Bitrate: 8_000_000}
	eventually("the first test", func() bool { return test(o) == nil })
	eventually("its result", func() bool { l := s.Status().Tests; return len(l) > 0 && l[0].Error == "" })
	if l := s.Status().Tests[0]; l.From != netip.MustParseAddr("127.0.0.1") || l.UDP || l.Sent < 4e6 || l.Received < 4e6 || l.Sent > 16e6 || l.Received > 16e6 {
		t.Errorf("%+v", l)
	}
	if err := test(speedtest.Options{Duration: 4}); err == nil || !strings.Contains(err.Error(), "duration exceeds") {
		t.Errorf("too long: %v", err)
	}
	if err := test(speedtest.Options{Duration: 1, Bitrate: 200_000_000}); err == nil || !strings.Contains(err.Error(), "larger than server limit") {
		t.Errorf("too fast: %v", err)
	}
	eventually("refused tests", func() bool { l := s.Status().Tests; return len(l) >= 3 && l[0].Error != "" && l[1].Error != "" })

	// Someone who wants far too many streams gets nothing, and the next one is served.
	_ = exec.Command("timeout", "10", "/usr/bin/iperf3", "--client", "127.0.0.1", "--port", "15201", "--parallel", "128", "--time", "1", "--bitrate", "64k").Run()
	eventually("a test after too many streams", func() bool { return test(o) == nil })

	s.Hold(s.Status().ServerOptions) // nothing changes
	if !s.Status().Running {
		t.Error("stopped without a reason")
	}
	s.Hold(&speedtest.ServerOptions{Port: 15203, MaxDuration: 3})
	if listening() {
		t.Error("still there after Hold")
	}
	if st := s.Status(); st.Running || len(st.Tests) > 0 || st.ServerOptions != nil {
		t.Errorf("%+v", st)
	}
}

// TestSpeedServerDiesWithUs: a server that stays behind keeps the port, without rules.
func TestSpeedServerDiesWithUs(t *testing.T) {
	needIperf(t)
	root := &Root{Tester: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if os.Getenv("SPEED_SERVER") != "" {
		t.Log(root.RunSpeedServer(t.Context(), speedtest.ServerOptions{Port: 15202}, io.Discard))
		return
	}
	listens := func() bool {
		c, err := net.DialTimeout("tcp", "127.0.0.1:15202", time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}
	wait := func(want bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); listens() != want; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("listens: %v", !want)
			}
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSpeedServerDiesWithUs$")
	cmd.Env = append(os.Environ(), "SPEED_SERVER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	wait(true)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	wait(false)
}

// TestSpeedTestArguments: whatever somebody enters stays an argument of iperf3.
func TestSpeedTestArguments(t *testing.T) {
	root := &Root{Tester: &syscall.Credential{Uid: 65534, Gid: 65534}}
	mark := filepath.Join(t.TempDir(), "mark")
	for _, in := range []string{"; touch F", "$(touch F)", "`touch F`", "| touch F", "&& touch F", "\ntouch F\n", "' ; touch F ; '", "\" ; touch F ; \"", "--logfile F", "${IFS}touch${IFS}F", "red --logfile F", "red\n", "*"} {
		in = strings.ReplaceAll(in, "F", mark)
		for _, field := range []string{"target", "source", "instance"} {
			for _, before := range []string{"", "127.0.0.1", "::1%", "red"} {
				b, err := json.Marshal(map[string]any{"target": "127.0.0.1", field: before + in})
				if err != nil {
					t.Fatal(err)
				}
				var o speedtest.Options
				if json.Unmarshal(b, &o) == nil && root.RunSpeedTest(t.Context(), o, io.Discard) == nil {
					t.Errorf("accepted: %s", b)
				}
			}
		}
		// Even if nobody had checked it.
		_ = exec.Command("/bin/sh", "-c", measure, "sh", "--client", "127.0.0.1", "--port", "1", "--title", in).Run()
	}
	if _, err := os.Stat(mark); err == nil {
		t.Error("the shell has run something else")
	}
}
