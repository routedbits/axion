package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dnsprovider"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/testutil"
)

type fakeListener struct {
	addrs       []string
	certificate string
}

func (f *fakeListener) UseCertificate(n string) { f.certificate = n }

func (f *fakeListener) Listen(a []string) error { f.addrs = a; return nil }

type fakeSSH struct {
	fakeListener
	SSHOptions
}

func (f *fakeSSH) Configure(o SSHOptions) { f.SSHOptions = o }

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, Feature{}.Schema(), text)
}

func TestApply(t *testing.T) {
	var host string
	l := &fakeListener{}
	f := Feature{
		SetHostname: func(h string) error { host = h; return nil },
		ResolvConf:  filepath.Join(t.TempDir(), "resolv.conf"), API: l, SSH: &fakeSSH{}, SetCertificates: func([]certs.Request) {}, SetDevice: func(string) {}, LearnedDNS: learned,
	}
	tests := []struct {
		in, host, resolv string
		addrs            []string
	}{
		{"", "", "", nil},
		{"system { host-name r1; name-server [ 192.0.2.53 2001:db8::53 ]; services { api { enable; } } }", "r1",
			"nameserver 192.0.2.53\nnameserver 2001:db8::53\n", []string{":8443"}},
		{"system { domain-name Example.net; name-server 192.0.2.53; }", "", "search example.net\nnameserver 192.0.2.53\n", nil},
		{"system { services { api { enable; port 443; listen-address [ 192.0.2.1 2001:db8::1 ]; } } }", "", "",
			[]string{"192.0.2.1:443", "[2001:db8::1]:443"}},
		{"system { services { api { port 443; } } }", "", "", nil}, // not enabled
	}
	for _, tt := range tests {
		if err := f.Apply(context.Background(), parse(t, tt.in)); err != nil {
			t.Fatal(err)
		}
		resolv, err := os.ReadFile(f.ResolvConf)
		if err != nil || host != tt.host || string(resolv) != tt.resolv || !slices.Equal(l.addrs, tt.addrs) {
			t.Errorf("%s:\nhost %q resolv %q addrs %q err %v", tt.in, host, resolv, l.addrs, err)
		}
	}
	f.SetHostname = func(string) error { return errors.New("denied") }
	if f.Apply(context.Background(), parse(t, "")) == nil {
		t.Error("error lost")
	}
}

func TestPasswordIsStoredHashed(t *testing.T) {
	c := parse(t, "system { login { user jo { class super-user; authentication { plain-text-password hunter2hunter2; } } } }")
	text := config.Text(c, config.Options{})
	if strings.Contains(text, "hunter2") || !strings.Contains(text, "encrypted-password $pbkdf2") {
		t.Errorf("got %s", text)
	}
	testutil.WantErrors(t, Feature{}.Validate(c))
}

func TestValidatePreventsLockout(t *testing.T) {
	testutil.WantErrors(t, Feature{}.Validate(parse(t, "")))
	testutil.WantErrors(t, Feature{}.Validate(parse(t, "system { login { user jo { class super-user; } user al { class operator; } } }")), "at least one user")
}

const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPKSUnyqMYPyoQ3ZZ0fYyCnYzSlcEHaVBQdcOB2aqNl jo@home"

func TestSSH(t *testing.T) {
	ssh := &fakeSSH{}
	f := Feature{SetHostname: func(string) error { return nil }, ResolvConf: filepath.Join(t.TempDir(), "r"), API: &fakeListener{}, SSH: ssh, SetCertificates: func([]certs.Request) {}, SetDevice: func(string) {}, LearnedDNS: learned}
	const user = `login { user jo { class super-user; authentication { plain-text-password "long enough"; ssh-key "` + key + `"; } } }`
	for _, tt := range []struct {
		services string
		addrs    []string
		options  SSHOptions
	}{
		{"", nil, SSHOptions{}},
		{"enable;", []string{":22"}, SSHOptions{}},
		{"enable; port 2222; listen-address 192.0.2.1; allow-passwords; allow-classical-key-exchange;", []string{"192.0.2.1:2222"}, SSHOptions{Passwords: true, ClassicalKEX: true}},
	} {
		c := parse(t, "system { "+user+" services { ssh { "+tt.services+" } } }")
		testutil.WantErrors(t, Feature{}.Validate(c))
		if err := f.Apply(context.Background(), c); err != nil || !slices.Equal(ssh.addrs, tt.addrs) || ssh.SSHOptions != tt.options {
			t.Errorf("%s: %+v, %v", tt.services, ssh, err)
		}
	}
	testutil.WantErrors(t, Feature{}.Validate(parse(t, "system { services { ssh { enable; port 8443; } api { enable; } } }")), "no user has an ssh-key", "same port")
	if got := Ports(parse(t, "system { services { ssh { enable; } api { port 1; } } }")); !slices.Equal(got, []string{"22"}) {
		t.Errorf("ports %v", got)
	}
}

func TestLoginTextsAndManagementInstance(t *testing.T) {
	var device string
	ssh := &fakeSSH{}
	f := Feature{SetHostname: func(string) error { return nil }, ResolvConf: filepath.Join(t.TempDir(), "resolv.conf"), API: &fakeListener{}, SSH: ssh, SetCertificates: func([]certs.Request) {}, SetDevice: func(d string) { device = d }, LearnedDNS: learned}
	c := parse(t, `system { management-instance mgmt; login { banner "one\ntwo"; message hello; } }`)
	if err := f.Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if device != "vrf-mgmt" || ssh.Banner != "one\ntwo\n" || Message(c, "message") != "hello\n" {
		t.Errorf("device %q, banner %q, message %q", device, ssh.Banner, Message(c, "message"))
	}
	if err := f.Apply(context.Background(), parse(t, "")); err != nil || device != "" || ssh.Banner != "" {
		t.Errorf("not reset: device %q, banner %q, %v", device, ssh.Banner, err)
	}
}

// learned stands for an instance whose DHCP server names a resolver.
func learned(instance string) []string {
	if instance == "mgmt" {
		return []string{"192.0.2.99"}
	}
	return nil
}

func TestNameServersFromDHCP(t *testing.T) {
	f := Feature{SetHostname: func(string) error { return nil }, ResolvConf: filepath.Join(t.TempDir(), "resolv.conf"), API: &fakeListener{}, SSH: &fakeSSH{}, SetCertificates: func([]certs.Request) {}, SetDevice: func(string) {}, LearnedDNS: learned}
	for in, want := range map[string]string{
		"system { management-instance mgmt; }":                        "nameserver 192.0.2.99\n",
		"system { management-instance mgmt; name-server 192.0.2.1; }": "nameserver 192.0.2.1\n",
		"": "",
	} {
		if err := f.Apply(context.Background(), parse(t, in)); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(f.ResolvConf); string(b) != want {
			t.Errorf("%q: %q, want %q", in, b, want)
		}
	}
}

func TestCertificates(t *testing.T) {
	var got []certs.Request
	api := &fakeListener{}
	f := Feature{SetHostname: func(string) error { return nil }, ResolvConf: filepath.Join(t.TempDir(), "r"), API: api, SSH: &fakeSSH{},
		SetCertificates: func(l []certs.Request) { got = l }, SetDevice: func(string) {}, LearnedDNS: learned}
	c := testutil.Config(t, f.Schema(), `system { certificate web { acme { domain [ a.example.net b.example.net ]; email x@example.net; } }
certificate test { acme { domain c.example.net; directory https://acme.example.net/dir; } } services { api { enable; certificate web; } } }`)
	testutil.WantErrors(t, append(config.Validate(c), f.Validate(c)...))
	if err := f.Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Directory != certs.LetsEncrypt || len(got[0].Domains) != 2 || got[1].Directory != "https://acme.example.net/dir" || api.certificate != "web" {
		t.Errorf("%+v, API uses %q", got, api.certificate)
	}
	if ports := strings.Join(Ports(c), " "); !strings.Contains(ports, "80") {
		t.Errorf("the check would not pass the firewall: %s", ports)
	}
	c = testutil.Config(t, f.Schema(), `system { certificate web; services { api { enable; port 80; certificate other; } } }`)
	testutil.WantErrors(t, append(config.Validate(c), f.Validate(c)...), "other", "needs acme with a domain")
	c = testutil.Config(t, f.Schema(), `system { certificate web { acme { domain a.example.net; } } services { api { enable; port 80; } } }`)
	testutil.WantErrors(t, f.Validate(c), "same port")
	const cloudflare = `dns { provider home; alias a._x.example.org; }`
	c = testutil.Config(t, f.Schema(), `system { certificate a { acme { domain *.example.net; } } certificate b { acme { domain b.example.net; dns { alias b.example.org; } } } }`)
	testutil.WantErrors(t, f.Validate(c), "certificate a: names with *", "certificate b: acme dns needs a provider")
	c = testutil.Config(t, f.Schema(), `system { certificate a { acme { domain *.example.net; `+cloudflare+` } } dns-provider another { cloudflare { api-token abcdefghij0123456789; } } dns-provider home { cloudflare { api-token 0123456789abcdefghij; } } }`)
	testutil.WantErrors(t, f.Validate(c))
	testutil.WantErrors(t, config.Validate(c))
	gone := testutil.Config(t, f.Schema(), `system { certificate a { acme { domain a.example.net; `+cloudflare+` } } dns-provider other; }`)
	testutil.WantErrors(t, append(config.Validate(gone), f.Validate(gone)...), "home", "dns-provider other: needs cloudflare")
	const key = `server ns.example.net; key-name axion; secret QUJDREVGR0hJSktMTU5PUA==;`
	both := testutil.Config(t, f.Schema(), `system { dns-provider both { cloudflare { api-token 0123456789abcdefghij; } dns-update { `+key+` } } dns-provider none { dns-update { port 5353; } } dns-provider own { dns-update { `+key+` } } }`)
	testutil.WantErrors(t, append(config.Validate(both), f.Validate(both)...), "server", "key-name", "secret", "both: either cloudflare or dns-update")
	if a := DNSProvider(both, "own"); a != (dnsprovider.Access{Server: dnsprovider.Server{Host: "ns.example.net", Port: 53, Key: "axion", Algorithm: "hmac-sha256", Secret: "QUJDREVGR0hJSktMTU5PUA=="}}) {
		t.Errorf("access %+v", a)
	}
	if slices.Contains(Ports(c), "80") {
		t.Error("port 80 is open without need")
	}
	if r := certificates(c)[0]; r.DNS != (certs.DNS{Access: dnsprovider.Access{Token: "0123456789abcdefghij"}, Alias: "a._x.example.org"}) {
		t.Errorf("request %+v", r)
	}
	leaf, _, _, _ := testutil.Certificate(t, time.Now(), "a.example.net")
	pem := strings.ReplaceAll(leaf, "\n", `\n`)
	c = testutil.Config(t, f.Schema(), `system { certificate a { acme { domain a.example.net; } chain "`+pem+`"; } certificate b { chain "`+pem+`"; } }`)
	testutil.WantErrors(t, f.Validate(c), "certificate a: either acme", "certificate b: both chain and private-key are needed")

	// One without names is good enough to be a client.
	nameless, _, _, private := testutil.Certificate(t, time.Now().Add(time.Hour))
	text := `system { certificate a { chain "` + strings.ReplaceAll(nameless, "\n", `\n`) + `"; private-key "` + strings.ReplaceAll(private, "\n", `\n`) + `"; } `
	testutil.WantErrors(t, f.Validate(testutil.Config(t, f.Schema(), text+"}")))
	testutil.WantErrors(t, f.Validate(testutil.Config(t, f.Schema(), text+"services { api { certificate a; } } }")), "services api certificate a: the certificate has no subject alternative names")
}

func TestNTP(t *testing.T) {
	f := Feature{SetHostname: func(string) error { return nil }, ResolvConf: filepath.Join(t.TempDir(), "r"), API: &fakeListener{}, SSH: &fakeSSH{}, SetCertificates: func([]certs.Request) {}, SetDevice: func(string) {}, LearnedDNS: learned}
	var got string
	f.SetNTP = func(servers []string, instance string) { got = strings.Join(servers, " ") + " from " + instance }
	c := testutil.Config(t, f.Schema(), `system { ntp { server [ 0.POOL.ntp.org 2001:db8::123 192.0.2.1 ]; } }`)
	if err := f.Apply(context.Background(), c); err != nil || got != "0.pool.ntp.org 2001:db8::123 192.0.2.1 from " {
		t.Errorf("got %q, %v", got, err)
	}
	for _, bad := range []string{"a_b", "1.2.3", "-x.org", "a..b"} {
		if _, err := schema.Host.Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSerialConsole(t *testing.T) {
	var got []int
	fail := errors.New("not possible")
	f := Feature{
		SetHostname: func(string) error { return nil }, SetSerialSpeed: func(b int) error {
			if got = append(got, b); b == 19200 {
				return fail
			}
			return nil
		},
		ResolvConf: filepath.Join(t.TempDir(), "resolv.conf"), API: &fakeListener{}, SSH: &fakeSSH{}, SetCertificates: func([]certs.Request) {}, SetDevice: func(string) {}, LearnedDNS: learned,
	}
	for _, tt := range []struct {
		in   string
		want error
	}{{"", nil}, {"system { console { serial { speed 9600; } } }", nil}, {"system { console { serial { speed 19200; } } }", fail}} {
		if err := f.Apply(context.Background(), parse(t, tt.in)); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v", tt.in, err)
		}
	}
	if !slices.Equal(got, []int{0, 9600, 19200}) {
		t.Errorf("%v", got)
	}
}

func TestAuthorities(t *testing.T) {
	_, _, root, _ := testutil.Certificate(t, time.Now().Add(-time.Hour)) // expired ones do not keep the router from starting
	text := strings.ReplaceAll(root, "\n", `\n`)
	c := testutil.Config(t, Feature{}.Schema(), `system { certificate-authority internal { chain "`+text+`"; } certificate-authority lab { chain "`+text+`"; only-where-named; } }`)
	testutil.WantErrors(t, append(config.Validate(c), Feature{}.Validate(c)...))
	if got, want := authorities(c), []outbound.Authority{{Name: "internal", PEM: root}, {Name: "lab", PEM: root, OnlyNamed: true}}; !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
	testutil.WantErrors(t, config.Validate(testutil.Config(t, Feature{}.Schema(), `system { certificate-authority internal { only-where-named; } }`)), "chain")
}
