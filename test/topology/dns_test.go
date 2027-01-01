//go:build topology

package topology

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestAnycastDNS: two routers answer on the same addresses, and a third one uses the
// closer of them. When its server does not work, the other one takes over.
//
//	a --- c --- b
func TestAnycastDNS(t *testing.T) {
	const (
		servers = `dns { server any { service-address [ 10.96.0.53 2001:db8:96::53 ]; zone example.net { dnssec { key k { private-key GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=; } } } } }
policy-options { policy-statement ALL { term dns { from protocol direct; then accept; } } }
`
		zone = "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 300\n@ NS ns\nns A 10.96.0.53\n"
	)
	n := start(t, map[string]string{
		"a": base(1, 13) + external(3, 13, "") + servers,
		"b": base(2, 23) + external(3, 23, "") + servers,
		"c": base(3, 13, 23) + "policy-options { policy-statement FAR { term all { then { local-preference 50; accept; } } } }\n" +
			external(1, 13, "") + strings.Replace(external(2, 23, ""), "import ALL", "import FAR", 1),
	}, link{"c:eth1", "a:eth1"}, link{"c:eth2", "b:eth1"})
	n.established("c", 4)
	load := func(router, text string) (string, error) {
		c := exec.Command("docker", "exec", "-i", prefix+router, "axion")
		c.Stdin = strings.NewReader("request dns load any example.net\n" + text + ".\n")
		out, err := c.CombinedOutput()
		return string(out), err
	}
	via := func(router int, link string) {
		t.Helper()
		n.shows("c", "show route 10.96.0.53 detail", "10.91."+link+"."+string(rune('0'+router))+" on")
		n.shows("c", "show route 2001:db8:96::53 detail", "2001:db8:"+link+"::"+string(rune('0'+router))+" on")
	}
	answers := func() time.Duration {
		t.Helper()
		var d time.Duration
		for _, address := range []string{"10.96.0.53", "2001:db8:96::53"} {
			d += n.until("c gets an answer from "+address, func() (bool, string) {
				out, _ := exec.Command("docker", "exec", prefix+"c", "nslookup", "-timeout=1", "-type=a", "ns.example.net.", address).CombinedOutput()
				return strings.Contains(string(out), "Name:\tns.example.net\nAddress: 10.96.0.53\n"), string(out)
			})
		}
		return d
	}

	// Without contents, nobody announces it.
	n.shows("a", "show dns", "no zone has contents")
	if out := n.run("c", "show route 10.96.0.53"); strings.Contains(out, "10.96.0.53/32") {
		t.Errorf("announced without contents:\n%s", out)
	}
	if out, err := load("b", zone); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	via(2, "23")
	answers()
	if out, err := load("a", zone); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	via(1, "13")
	answers()
	if out, err := load("a", zone+"x A 1.2.3\n"); err == nil || !strings.Contains(out, "line 5: invalid IPv4 address") {
		t.Errorf("%v\n%s", err, out)
	}
	answers()

	// The process dies again and again.
	docker(t, "exec", "-d", prefix+"a", "sh", "-c", "while sleep 0.1; do killall -9 knotd 2>/dev/null; done")
	n.shows("c", "show route 10.96.0.53 detail", "10.91.23.2 on")
	d := answers()
	t.Logf("another answer after %v", d.Round(100*time.Millisecond))
	via(2, "23")
}
