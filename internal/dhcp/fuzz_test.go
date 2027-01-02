package dhcp

import (
	"testing"
	"time"

	"github.com/routedbits/axion/test/fuzz"
)

// The variables contain what a server on the network has sent.
func FuzzLease(f *testing.F) {
	f.Add("192.0.2.5", "24", "192.0.2.1", "198.51.100.0/24 192.0.2.2", "9.9.9.9", "3600", false)
	f.Add("2001:db8::5", "", "", "", "2001:db8::53", "", true)
	f.Add("2001:db8::5", "", "", "", ":: ::1 ::ffff:127.0.0.1", "", true)
	f.Add("::ffff:0.0.0.0", "", "", "", "", "", true)
	f.Fuzz(func(t *testing.T, ip, mask, router, static, dns, lease string, v6 bool) {
		fuzz.Limit(t)
		l, err := parse(Client{V6: v6}, map[string]string{"ip": ip, "ipv6": ip, "mask": mask, "router": router, "staticroutes": static, "dns": dns, "lease": lease}, time.Unix(0, 0))
		if err != nil {
			return
		}
		if a := l.Address.Addr(); !l.Address.IsValid() || a.Is4In6() || usable(a, !v6) != nil {
			t.Fatalf("%+v", l)
		}
		for _, a := range l.DNS {
			if a = a.WithZone("").Unmap(); a.IsUnspecified() || a.IsLoopback() {
				t.Fatalf("%+v", l)
			}
		}
		for _, r := range l.Routes {
			if !r.Destination.IsValid() {
				t.Fatalf("%+v", l)
			}
		}
	})
}
