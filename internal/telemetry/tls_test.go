package telemetry

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/testutil"
)

// collectorTLS is a syslog server.
func collectorTLS(t *testing.T, c *tls.Config) (address string, got chan string) {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	got = make(chan string, 100)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r, n := bufio.NewReader(c), 0
				for {
					if _, err := fmt.Fscanf(r, "%d ", &n); err != nil {
						return
					}
					b := make([]byte, n)
					_, _ = io.ReadFull(r, b)
					got <- string(b[strings.LastIndex(string(b), "- ")+2:])
				}
			}()
		}
	}()
	return l.Addr().String(), got
}

func pair(t *testing.T, names ...string) (c tls.Certificate, root string) {
	t.Helper()
	leaf, intermediate, root, key := testutil.Certificate(t, time.Now().Add(time.Hour), names...)
	c, err := tls.X509KeyPair([]byte(leaf+intermediate), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return c, root
}

func silence(t *testing.T, got <-chan string, why string) {
	t.Helper()
	select {
	case s := <-got:
		t.Errorf("%s: %q arrived", why, s)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestPrivateAuthority: destinations follow a change of the authorities while they run, and
// without being configured again.
func TestPrivateAuthority(t *testing.T) {
	defer outbound.SetAuthorities(nil)
	server, root := pair(t, "127.0.0.1")
	address, syslog := collectorTLS(t, &tls.Config{Certificates: []tls.Certificate{server}})
	loki := make(chan string, 100)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { loki <- "pushed" }))
	s.TLS, s.Config.ErrorLog = &tls.Config{Certificates: []tls.Certificate{server}}, log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()

	x := exporter(t)
	only, named := Selection{Level: logs.Debug, Sources: []string{logs.Bird}}, outbound.TLS{Authority: "internal"}
	x.Configure(Config{BufferSize: logs.DefaultSize, Syslog: []Syslog{{Name: "a", Address: address, Transport: TLS, Secure: named, Selection: only}},
		Loki: []Loki{{Name: "b", Endpoint: Endpoint{URL: s.URL, TLS: named}, Selection: only}}})
	x.Buffer.Append(entry(logs.Info, "one"))
	silence(t, syslog, "without the authority")
	silence(t, loki, "without the authority")
	outbound.SetAuthorities([]outbound.Authority{{Name: "internal", PEM: root, OnlyNamed: true}})
	if m := receive(t, syslog); m != "one" {
		t.Errorf("got %q", m)
	}
	receive(t, loki)

	// The connection is still open, but its server is not trusted any more.
	_, other := pair(t, "127.0.0.1")
	outbound.SetAuthorities([]outbound.Authority{{Name: "internal", PEM: other}})
	x.Buffer.Append(entry(logs.Info, "two"))
	silence(t, syslog, "with another authority")
	silence(t, loki, "with another authority")
}

// TestRefusedClientLosesNothing: with TLS 1.3, a server refuses a certificate only after the
// connection seems to work. What was sent until then must arrive later.
func TestRefusedClientLosesNothing(t *testing.T) {
	server, root := pair(t, "127.0.0.1")
	outbound.SetAuthorities([]outbound.Authority{{Name: "internal", PEM: root}})
	defer outbound.SetAuthorities(nil)
	good, goodRoot := pair(t, "router1")
	wrong, _ := pair(t, "router1")
	var current atomic.Pointer[tls.Certificate]
	current.Store(&wrong)
	outbound.SetCertificates(func(string) (*tls.Certificate, error) { return current.Load(), nil })
	defer outbound.SetCertificates(nil)
	clients := x509.NewCertPool()
	clients.AppendCertsFromPEM([]byte(goodRoot))
	address, got := collectorTLS(t, &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients})

	x := exporter(t)
	conf := Syslog{Name: "a", Address: address, Transport: TLS, Selection: Selection{Level: logs.Debug, Sources: []string{logs.Bird}}}
	x.Configure(Config{BufferSize: logs.DefaultSize, Syslog: []Syslog{conf}})
	x.Buffer.Append(entry(logs.Info, "one"))
	silence(t, got, "without a certificate")
	conf.Secure.Certificate = "router1"
	x.Configure(Config{BufferSize: logs.DefaultSize, Syslog: []Syslog{conf}})
	silence(t, got, "with the wrong certificate")
	current.Store(&good)
	if m := receive(t, got); m != "one" {
		t.Errorf("got %q", m)
	}
}
