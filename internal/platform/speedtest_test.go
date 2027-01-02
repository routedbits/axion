package platform

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/speedtest"
)

// speedServer starts an iperf3 server and returns its port.
func speedServer(t *testing.T) int {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/usr/bin/iperf3"); err != nil {
		t.Skip("needs iperf3")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	cmd := exec.Command("/usr/bin/iperf3", "--server", "--port", strconv.Itoa(port), "--forceflush")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if _, err := io.ReadAtLeast(out, make([]byte, 1000), 50); err != nil { // that it listens
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, out) }()
	return port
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
