package dhcp

import (
	"testing"
	"time"
)

// The variables contain what a server on the network has sent.
func FuzzLease(f *testing.F) {
	f.Add("192.0.2.5", "24", "192.0.2.1", "198.51.100.0/24 192.0.2.2", "9.9.9.9", "3600", false)
	f.Add("2001:db8::5", "", "", "", "2001:db8::53", "", true)
	f.Fuzz(func(t *testing.T, ip, mask, router, static, dns, lease string, v6 bool) {
		l, err := parse(Client{V6: v6}, map[string]string{"ip": ip, "ipv6": ip, "mask": mask, "router": router, "staticroutes": static, "dns": dns, "lease": lease}, time.Unix(0, 0))
		if err != nil {
			return
		}
		if !l.Address.IsValid() || usable(l.Address.Addr(), !v6) != nil {
			t.Fatalf("%+v", l)
		}
		for _, r := range l.Routes {
			if !r.Destination.IsValid() {
				t.Fatalf("%+v", l)
			}
		}
	})
}
