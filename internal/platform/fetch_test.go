package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/testutil"
)

type slot struct{ bytes.Buffer }

func (s *slot) WriteAt(p []byte, _ int64) (int, error) { return s.Write(p) }
func (*slot) ReadAt([]byte, int64) (int, error)        { return 0, io.EOF }
func (*slot) Size() (int64, error)                     { return 1 << 20, nil }
func (*slot) Sync() error                              { return nil }
func (*slot) Close() error                             { return nil }

type noEnv struct{}

func (noEnv) Load() (image.Env, error) { return image.Env{"axion_default": "a"}, nil }
func (noEnv) Save(image.Env) error     { return nil }

func TestFetch(t *testing.T) {
	content := strings.Repeat("no image", 1000)
	sum := sha256.Sum256([]byte(content))
	good := hex.EncodeToString(sum[:])
	mux := http.NewServeMux()
	mux.HandleFunc("/img", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, content) })
	plain := httptest.NewServer(mux)
	defer plain.Close()
	mux.Handle("/insecure", http.RedirectHandler(plain.URL+"/img", http.StatusFound))
	mux.Handle("/loop", http.RedirectHandler("/loop", http.StatusFound))
	secure := httptest.NewTLSServer(mux)
	defer secure.Close()

	dial := (&net.Dialer{}).DialContext // all are on this machine
	fetch := func(url, sum string) (string, error) {
		s := &slot{}
		m := &Machine{dial: dial, System: &Root{SlotSet: &image.Slots{Running: "a", Env: noEnv{}, Open: func(string, bool) (image.Partition, error) { return s, nil }}}}
		_, err := m.Fetch(context.Background(), url, api.UpgradeOptions{SHA256: sum})
		// Until it is verified, the beginning is only in memory.
		return strings.TrimLeft(s.String(), "\x00"), err
	}
	if _, err := (&Machine{}).Fetch(context.Background(), secure.URL+"/img", api.UpgradeOptions{}); !errors.Is(err, outbound.ErrInternal) {
		t.Errorf("a service of the router itself was asked: %v", err)
	}
	if _, err := fetch(secure.URL+"/img", ""); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("an unknown certificate was accepted: %v", err)
	}

	outbound.SetAuthorities([]outbound.Authority{{Name: "test", PEM: testutil.PEM(secure.Certificate())}})
	defer outbound.SetAuthorities(nil)
	// The fake image is written and then refused for its missing signature.
	for _, x := range []struct{ url, sum string }{{secure.URL + "/img", ""}, {plain.URL + "/img", good}, {secure.URL + "/insecure", good}} {
		if got, err := fetch(x.url, x.sum); got != content[4096:] || err == nil || strings.Contains(err.Error(), "checksum") {
			t.Errorf("%v: wrote %q, %v", x, got, err)
		}
	}
	for name, x := range map[string]struct{ url, sum, want string }{
		"plain http":             {plain.URL + "/img", "", outbound.ErrPlain.Error()},
		"redirect to http":       {secure.URL + "/insecure", "", outbound.ErrPlain.Error()},
		"wrong checksum":         {plain.URL + "/img", strings.Repeat("00", 32), "the image has the checksum " + good},
		"checksum of other kind": {plain.URL + "/img", "abcd", "not a SHA-256"},
		"missing":                {secure.URL + "/none", "", "404"},
		"loop":                   {secure.URL + "/loop", "", "too many redirects"},
		"file":                   {"file:///etc/passwd", "", "not a http"},
		"no host":                {"https:///x", "", "not a http"},
	} {
		if _, err := fetch(x.url, x.sum); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v, want %q", name, err, x.want)
		}
	}
	// The same for an upload.
	s := &slot{}
	m := &Root{SlotSet: &image.Slots{Running: "a", Env: noEnv{}, Open: func(string, bool) (image.Partition, error) { return s, nil }}}
	for sum, want := range map[string]string{strings.Repeat("00", 32): "the image has the checksum " + good, "abcd": "not a SHA-256", good: "not a system image"} {
		if _, err := m.Upgrade(strings.NewReader(content), api.UpgradeOptions{SHA256: sum}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("upload with checksum %s: %v, want %q", sum, err, want)
		}
	}
	if _, err := fetch(plain.URL+"/img", ""); !errors.Is(err, outbound.ErrPlain) {
		t.Errorf("err = %v", err)
	}
}

func TestCapture(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nfor a; do last=$a; done\n[ \"$last\" = bad ] && { echo 'syntax error' >&2; exit 1; }\necho \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "tcpdump"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	for _, x := range []struct {
		o    api.CaptureOptions
		want string
	}{
		{api.CaptureOptions{Interface: "eth0", Filter: "-w /etc/passwd", Count: 3, Verbose: true}, "-i eth0 -n -U --immediate-mode -l -tttt -v -c 3 -- -w /etc/passwd\n"},
		{api.CaptureOptions{Interface: "eth0", Pcap: true}, "-i eth0 -n -U --immediate-mode -w - --\n"},
		{api.CaptureOptions{Interface: "eth0", Filter: "bad"}, "tcpdump: syntax error\n"},
		{api.CaptureOptions{Interface: "eth0", Filter: "bad", Pcap: true}, ""},
	} {
		var b strings.Builder
		if err := (&Machine{}).Capture(context.Background(), x.o, &b); err != nil || b.String() != x.want {
			t.Errorf("%+v: %q, %v", x.o, b.String(), err)
		}
	}
}

func TestLoad(t *testing.T) {
	m, _ := machine(t)
	for name, content := range map[string]string{"loadavg": "0.75 0.5 0.1 1/100 5\n", "stat": "cpu  100 0 100 700 100 0 0 0 50 0\ncpu0 1\n",
		"sys/net/netfilter/nf_conntrack_count": "7\n", "sys/net/netfilter/nf_conntrack_max": "1000\n"} {
		p := filepath.Join(m.Proc, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(content), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	m.sample = cpuSample{busy: 100, total: 800}
	i, err := m.Info()
	// 100 of the 200 ticks since the sample were busy.
	if err != nil || i.CPUPercent != 50 || i.Load != 0.75 || i.Connections != 7 || i.ConnectionsMax != 1000 {
		t.Errorf("%+v, %v", i, err)
	}
	m.sample.busy = 0
	if i, _ := m.Info(); i.CPUPercent != 50 {
		t.Errorf("%v%%, measured over too short a time", i.CPUPercent)
	}
}
