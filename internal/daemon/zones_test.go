package daemon

import (
	"log/slog"
	"os/exec"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/dns"
)

// TestZonesInBackups: they arrive as they were sent, and say what was changed here.
func TestZonesInBackups(t *testing.T) {
	if _, err := exec.LookPath("kzonecheck"); err != nil {
		t.Skip("needs Knot")
	}
	p := parts{dns: &dns.Manager{Contents: t.TempDir(), Temp: t.TempDir(), Log: slog.New(slog.DiscardHandler)}}
	const name, text = "0/25.2.0.192.in-addr.arpa", "@ 300 SOA a.example. b.example. 1 2 3 4 5\n@ 300 NS a.example. ; comment\n"
	p.dns.Configure([]dns.Server{{Name: "ns1", Memory: 64, Zones: []dns.Zone{{Name: name}}}})
	z := dns.Stored{Server: "ns1", Zone: name}
	if _, _, err := p.dns.Put(t.Context(), z, "automation", text); err != nil {
		t.Fatal(err)
	}
	p.dns.Configure(nil) // the contents stay, so the backup has them
	l, err := p.zoneFiles()
	if err != nil || len(l) != 1 || l[0].Path != "dns/ns1/0+25.2.0.192.in-addr.arpa" || l[0].User != "automation" || l[0].Note != "sent by automation" {
		t.Fatalf("%+v, %v", l, err)
	}
	if got, err := l[0].Read(0); got != text || err != nil {
		t.Errorf("%q, %v", got, err)
	}
	p.dns.Configure([]dns.Server{{Name: "ns1", Memory: 64, Zones: []dns.Zone{{Name: name}}}})
	if _, _, err := p.dns.Edit(t.Context(), z, "jo", dns.AddRecords, dns.Records{Name: "5", Type: "PTR"}, dns.Values{Values: []string{"h.example."}}); err != nil {
		t.Fatal(err)
	}
	if l, err = p.zoneFiles(); err != nil || l[0].Note != "changed by jo. Since the zone was sent: 5.0/25.2.0.192.in-addr.arpa. PTR" {
		t.Errorf("%+v, %v", l, err)
	}
	if got, err := l[0].Read(0); err != nil || !strings.HasPrefix(got, text+"5.0/25.") {
		t.Errorf("%q, %v", got, err)
	}
}
