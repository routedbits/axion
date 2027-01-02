// Package system configures the host name, DNS, users and the API service.
package system

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dnsprovider"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/memguard"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

// DefaultPort is where the API listens.
const DefaultPort = 8443

// Listener is the remote API endpoint.
type Listener interface {
	// Listen replaces the set of addresses that the API is reachable on.
	Listen(addrs []string) error
}

// Feature implements engine.Feature.
type Feature struct {
	// SetHostname names the router, "" if no name is configured.
	SetHostname func(string) error
	// SetSerialSpeed, if set, is told the speed of the serial console in baud, 0 for the
	// default.
	SetSerialSpeed func(int) error
	// SetDomain, if set, is told the domain of the router, "" for none.
	SetDomain  func(string)
	ResolvConf string // path
	API        SecureListener
	// SetCertificates selects the certificates to obtain.
	SetCertificates func([]certs.Request)
	// SetAuthorities, if set, selects the private certificate authorities to trust.
	SetAuthorities func([]outbound.Authority)
	// SetMemoryProtection, if set, tells whether BGP is stopped before the
	// memory runs out, and how long at first.
	SetMemoryProtection func(enabled bool, retry time.Duration)
	// SetNTP, if set, selects the servers that the clock follows.
	SetNTP func(servers []string, instance string)
	SSH    SSH
	// SetDevice selects the device for all connections of the router itself.
	SetDevice func(string)
	// LearnedDNS returns the name servers that an instance got from DHCP.
	LearnedDNS func(instance string) []string
	// SetNameServers, if set, is told about the DNS servers as well.
	SetNameServers func([]string)
}

// SecureListener is a server that can use a certificate by name.
type SecureListener interface {
	Listener
	UseCertificate(name string)
}

// ChallengePort is where certificate authorities check domains.
const ChallengePort = 80

var certificateDomain = schema.Match("<domain>", `(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]`)

// CertificateRef is the statement that selects a certificate for a service.
func CertificateRef(help string) *schema.Node {
	return &schema.Node{Name: "certificate", Help: help, Kind: schema.Leaf, Type: schema.Name, Ref: []string{"system", "certificate"}}
}

// AuthorityRef is the statement that limits a connection to one private authority.
func AuthorityRef() *schema.Node {
	return &schema.Node{Name: "certificate-authority", Help: "Accept only certificates of this authority, not those of public ones", Kind: schema.Leaf, Type: schema.Name, Ref: []string{"system", "certificate-authority"}}
}

// ClientCertificateRef is the statement that selects what a connection tells about this router.
func ClientCertificateRef() *schema.Node {
	return &schema.Node{Name: "client-certificate", Help: "Certificate by which this router shows the server who it is (default: none)", Kind: schema.Leaf, Type: schema.Name, Ref: []string{"system", "certificate"}}
}

// CheckServerCertificate tells why a service cannot use a certificate, "" for none.
func CheckServerCertificate(c *config.Node, name string) error {
	n := c.Get("system").Entry("certificate", name)
	if !n.Has("chain") {
		return nil
	}
	pair, err := certs.Pair(n.Str("chain"), n.Str("private-key"))
	if err != nil {
		return nil //nolint:nilerr // reported for the certificate itself
	}
	if err := certs.ForServer(pair); err != nil {
		return fmt.Errorf("certificate %s: %w", name, err)
	}
	return nil
}

func authorities(c *config.Node) (out []outbound.Authority) {
	for _, n := range c.Get("system").Entries("certificate-authority") {
		out = append(out, outbound.Authority{Name: n.Key, PEM: n.Str("chain"), OnlyNamed: n.Has("only-where-named")})
	}
	return out
}

func checkDirectory(s string) (string, error) {
	if u, err := url.Parse(s); err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("not a https URL")
	}
	return s, nil
}

func certificates(c *config.Node) (out []certs.Request) {
	for _, n := range c.Get("system").Entries("certificate") {
		r := certs.Request{Name: n.Key, Chain: n.Str("chain"), Key: n.Str("private-key")}
		if a := n.Get("acme"); n.Has("acme") {
			r.Domains, r.Email, r.Directory = a.Strs("domain"), a.Str("email"), cmp.Or(a.Str("directory"), certs.LetsEncrypt)
			if d := a.Get("dns"); d != nil {
				r.DNS = certs.DNS{Access: DNSProvider(c, d.Str("provider")), Alias: d.Str("alias")}
			}
		}
		out = append(out, r)
	}
	return out
}

// DNSProvider returns what opens a configured provider.
func DNSProvider(c *config.Node, name string) dnsprovider.Access {
	n := c.Get("system").Entry("dns-provider", name)
	if u := n.Get("dns-update"); u != nil {
		return dnsprovider.Access{Server: dnsprovider.Server{Host: u.Str("server"), Port: u.Int("port", defaultDNSPort), Key: u.Str("key-name"),
			Algorithm: cmp.Or(u.Str("algorithm"), dnsprovider.Algorithms[0]), Secret: u.Str("secret")}}
	}
	return dnsprovider.Access{Token: n.Get("cloudflare").Str("api-token")}
}

func checkProviders(c *config.Node) (errs []error) {
	for _, n := range c.Get("system").Entries("dns-provider") {
		switch cloudflare, update := n.Has("cloudflare"), n.Has("dns-update"); {
		case cloudflare && update:
			errs = append(errs, fmt.Errorf("system dns-provider %s: either cloudflare or dns-update, but not both", n.Key))
		case !update && !n.Get("cloudflare").Has("api-token"):
			errs = append(errs, fmt.Errorf("system dns-provider %s: needs cloudflare with an api-token, or dns-update", n.Key))
		}
	}
	return errs
}

const defaultDNSPort = 53

func checkCertificates(c *config.Node) (errs []error) {
	for _, n := range c.Get("system").Entries("certificate") {
		var err error
		switch loaded := n.Has("chain") || n.Has("private-key"); {
		case loaded && n.Has("acme"):
			err = errors.New("either acme, or chain and private-key, but not both")
		case loaded:
			// Expired ones pass: they must not keep the rest of the
			// configuration from starting.
			_, err = certs.Pair(n.Str("chain"), n.Str("private-key"))
		case len(n.Get("acme").Strs("domain")) == 0:
			err = fmt.Errorf("needs acme with a domain, or a certificate of your own: load certificate %s", n.Key)
		case n.Get("acme").Has("dns"):
			if !n.Get("acme", "dns").Has("provider") {
				err = errors.New("acme dns needs a provider, see system dns-provider")
			}
		case slices.ContainsFunc(n.Get("acme").Strs("domain"), func(d string) bool { return d[0] == '*' }):
			err = errors.New("names with * need acme dns")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("system certificate %s: %w", n.Key, err))
		}
	}
	return errs
}

// DefaultSSHPort is where SSH clients connect.
const DefaultSSHPort = 22

// SSH is the SSH server.
type SSH interface {
	Listener
	// Configure sets options for new connections.
	Configure(o SSHOptions)
}

// SSHOptions are deviations from the safe defaults.
type SSHOptions struct {
	Passwords    bool // allow passwords besides keys
	ClassicalKEX bool // allow key exchange without post-quantum protection
	Banner       string
}

func bauds() (names []string) {
	for _, b := range image.Bauds {
		names = append(names, strconv.Itoa(b))
	}
	return names
}

// Name implements engine.Feature.
func (Feature) Name() string { return "system" }

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	class := func() *schema.Node {
		return &schema.Node{Name: "class", Help: "Permissions", Kind: schema.Leaf, Type: schema.Enum(auth.ClassNames()...), Required: true}
	}
	return []*schema.Node{{Name: "system", Help: "Host settings", Children: []*schema.Node{
		{Name: "host-name", Help: "Name of this router", Kind: schema.Leaf,
			Type: schema.Match("<host-name>", `[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?`)},
		{Name: "domain-name", Help: "Domain of this router, which completes names without a dot, too", Kind: schema.Leaf, Type: schema.Domain},
		{Name: "ntp", Help: "Keep the clock right with NTP servers", Children: []*schema.Node{
			{Name: "server", Help: "Names or addresses; three or more, so that a wrong one is noticed", Kind: schema.LeafList, Type: schema.Host},
			vrf.Selector(),
		}},
		{Name: "name-server", Help: "DNS resolvers", Kind: schema.LeafList, Type: schema.Address},
		{Name: "management-instance", Help: "Routing instance for SSH, the API, collection of metrics, DNS, certificates and downloads (default: the default instance)", Kind: schema.Leaf, Type: vrf.NameType, Ref: []string{"routing-instances"}},
		{Name: "console", Help: "Local console", Children: []*schema.Node{
			{Name: "serial", Help: "First serial port (not in containers)", Children: []*schema.Node{
				{Name: "speed", Help: fmt.Sprintf("Baud, for the boot menu, messages of the kernel and the login (default: %d)", image.DefaultBaud), Kind: schema.Leaf, Type: schema.Enum(bauds()...)},
			}},
		}},
		{Name: "login", Help: "User accounts and messages", Children: []*schema.Node{
			auth.LockoutSchema(),
			{Name: "banner", Help: "Text before the login, with \\n for new lines", Kind: schema.Leaf, Type: schema.Lines},
			{Name: "message", Help: "Text after the login instead of the logo, with \\n for new lines", Kind: schema.Leaf, Type: schema.Lines},
			{Name: "idle-timeout", Help: "Minutes without a key after which the command line logs out, over SSH and on the console; displays that only end with a key do not prevent it (default: never)", Kind: schema.Leaf, Type: schema.Uint(1, 1440)},
			{Name: "hide-status", Help: "Do not summarize the state of the router after the login", Kind: schema.Flag},
			{Name: "user", Help: "Account", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
				class(),
				{Name: "authentication", Help: "Credentials", Children: []*schema.Node{
					{Name: "encrypted-password", Help: "Hashed password", Kind: schema.Leaf, Secret: true, Type: schema.Func("<hash>", auth.CheckHash)},
					{Name: "plain-text-password", Help: "New password, stored as hash", Kind: schema.Leaf, Type: schema.Text,
						Transform: func(v string) (string, string, error) {
							h, err := auth.HashPassword(v)
							return "encrypted-password", h, err
						}},
					{Name: "ssh-key", Help: "Public keys for SSH, in quotes", Kind: schema.LeafList, Type: schema.Func(`<"ssh-ed25519 AAAA...">`, auth.CheckKey)},
				}},
			}},
		}},
		{Name: "memory-protection", Help: "Stop BGP and RPKI for a while if the memory does not suffice, so that the router stays usable (default: on; not in containers)", Children: []*schema.Node{
			{Name: "disable", Help: "Do nothing, at the risk that the machine hangs", Kind: schema.Flag},
			{Name: "retry-minutes", Help: "First pause; each further one takes twice as long, up to an hour (default: 5)", Kind: schema.Leaf, Type: schema.Uint(1, 1440)},
		}},
		{Name: "dns-provider", Help: "Access to domains that somebody else serves, to change their records", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			{Name: "cloudflare", Help: "Domains that are managed by Cloudflare", Children: []*schema.Node{
				{Name: "api-token", Help: "Token with the permissions Zone Read and DNS Edit, for the needed zones only", Kind: schema.Leaf, Type: schema.Match("<token>", `[A-Za-z0-9_-]{20,200}`), Secret: true},
			}},
			{Name: "dns-update", Help: "Domains on a DNS server that accepts updates with a key (RFC 2136, TSIG)", Children: []*schema.Node{
				{Name: "server", Help: "Primary server of the domains", Kind: schema.Leaf, Type: schema.Host, Required: true},
				{Name: "port", Help: fmt.Sprintf("TCP port (default: %d)", defaultDNSPort), Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
				{Name: "key-name", Help: "Name of the key, the same as on the server", Kind: schema.Leaf, Type: schema.Match("<name>", `[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})){0,7}`), Required: true},
				{Name: "algorithm", Help: "Algorithm of the key (default: " + dnsprovider.Algorithms[0] + ")", Kind: schema.Leaf, Type: schema.Enum(dnsprovider.Algorithms...)},
				{Name: "secret", Help: "Secret of the key in base64", Kind: schema.Leaf, Type: schema.Func("<base64>", dnsprovider.ParseSecret), Required: true, Secret: true},
			}},
		}},
		{Name: "certificate", Help: "Certificate for the API and other services", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			{Name: "acme", Help: "Obtain and renew it from Let's Encrypt or another ACME server, whose terms you accept with it", Children: []*schema.Node{
				{Name: "domain", Help: "Names that lead to this router; port 80 must be reachable unless dns is used", Kind: schema.LeafList, Type: certificateDomain},
				{Name: "dns", Help: "Prove with DNS records that the domains are yours, without an open port", Children: []*schema.Node{
					{Name: "provider", Help: "Where the domains, or the alias, are managed", Kind: schema.Leaf, Type: schema.Name, Ref: []string{"system", "dns-provider"}},
					{Name: "alias", Help: "Name to which _acme-challenge of each domain leads with a CNAME", Kind: schema.Leaf, Type: schema.Match("<name>", `(_?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]`)},
				}},
				{Name: "email", Help: "Contact for the authority", Kind: schema.Leaf, Type: schema.Match("<address>", `[^@\s]+@[^@\s]+`)},
				{Name: "directory", Help: "ACME server (default: Let's Encrypt)", Kind: schema.Leaf, Type: schema.Func("<url>", checkDirectory)},
			}},
			{Name: "chain", Help: "Certificate of your own with its intermediate ones, PEM (see: load certificate)", Kind: schema.Leaf, Type: schema.Func("<pem>", certs.ParseChain)},
			{Name: "private-key", Help: "Key of that certificate, PEM without passphrase (see: load certificate)", Kind: schema.Leaf, Type: schema.Func("<pem>", certs.ParseKey), Secret: true},
		}},
		{Name: "certificate-authority", Help: "Private authority whose certificates this router accepts from all servers, besides those of public ones", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			{Name: "chain", Help: "One or more certificates of the authority, PEM (see: load certificate-authority)", Kind: schema.Leaf, Type: schema.Func("<pem>", outbound.CheckAuthority), Required: true},
			{Name: "only-where-named", Help: "Trust it only for connections that name it", Kind: schema.Flag},
		}},
		{Name: "services", Help: "Management services", Children: []*schema.Node{
			{Name: "ssh", Help: "Command line over SSH, for users with an ssh-key", Children: []*schema.Node{
				{Name: "enable", Help: "Accept connections", Kind: schema.Flag},
				{Name: "listen-address", Help: "Local addresses (default: all)", Kind: schema.LeafList, Type: schema.Address},
				{Name: "port", Help: fmt.Sprintf("TCP port (default: %d)", DefaultSSHPort), Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
				{Name: "allow-passwords", Help: "Accept passwords too, not only keys", Kind: schema.Flag},
				{Name: "allow-classical-key-exchange", Help: "Accept clients without post-quantum key exchange (before OpenSSH 9.9)", Kind: schema.Flag},
			}},
			{Name: "api", Help: "HTTPS API", Children: []*schema.Node{
				{Name: "enable", Help: "Accept remote connections", Kind: schema.Flag},
				{Name: "listen-address", Help: "Local addresses (default: all)", Kind: schema.LeafList, Type: schema.Address},
				{Name: "port", Help: fmt.Sprintf("TCP port (default: %d)", DefaultPort), Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
				CertificateRef("Certificate for the domains it has (default: a self-signed one)"),
				{Name: "token", Help: "Token for automation (see: request api-token)", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
					class(),
					{Name: "hash", Help: "SHA-256 of the token", Kind: schema.Leaf, Type: schema.Match("<sha256>", `[0-9a-f]{64}`), Required: true, Secret: true},
				}},
			}},
		}},
	}}}
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	users := c.Get("system", "login").Entries("user")
	var errs []error
	if s := c.Get("system", "services", "ssh"); s.Has("enable") && !slices.ContainsFunc(users, func(u *config.Node) bool {
		return u.Get("authentication").Has("ssh-key") || s.Has("allow-passwords")
	}) {
		errs = append(errs, errors.New("system services ssh: no user has an ssh-key, so nobody could log in"))
	}
	errs = append(errs, checkProviders(c)...)
	errs = append(errs, checkCertificates(c)...)
	if err := CheckServerCertificate(c, c.Get("system", "services", "api").Str("certificate")); err != nil {
		errs = append(errs, fmt.Errorf("system services api %w", err))
	}
	ports := Ports(c)
	if slices.Sort(ports); len(slices.Compact(slices.Clone(ports))) != len(ports) {
		errs = append(errs, errors.New("system services: two services use the same port"))
	}
	for _, u := range users {
		if u.Str("class") == auth.SuperUser.String() && u.Get("authentication").Has("encrypted-password") {
			return errs
		}
	}
	if len(users) == 0 {
		return errs
	}
	return append(errs, errors.New("system login: at least one user needs class super-user and a password, or nobody can administer this router"))
}

// Check implements engine.Feature.
func (Feature) Check(context.Context, *config.Node) error { return nil }

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	sys := c.Get("system")
	var resolv strings.Builder
	domain := sys.Str("domain-name")
	if domain != "" {
		fmt.Fprintf(&resolv, "search %s\n", domain)
	}
	if f.SetDomain != nil {
		f.SetDomain(domain)
	}
	servers := sys.Strs("name-server")
	if len(servers) == 0 {
		servers = f.LearnedDNS(sys.Str("management-instance"))
	}
	for _, s := range servers {
		fmt.Fprintf(&resolv, "nameserver %s\n", s)
	}
	if f.SetNameServers != nil {
		f.SetNameServers(servers)
	}
	ssh := sys.Get("services", "ssh")
	// All listeners and connections below depend on it.
	f.SetDevice(vrf.Device(sys.Str("management-instance")))
	f.SSH.Configure(SSHOptions{Banner: Message(c, "banner"), Passwords: ssh.Has("allow-passwords"), ClassicalKEX: ssh.Has("allow-classical-key-exchange")})
	if f.SetAuthorities != nil {
		f.SetAuthorities(authorities(c))
	}
	f.SetCertificates(certificates(c))
	if f.SetNTP != nil {
		n := c.Get("system", "ntp")
		f.SetNTP(n.Strs("server"), vrf.Selected(n))
	}
	if f.SetMemoryProtection != nil {
		p := c.Get("system", "memory-protection")
		f.SetMemoryProtection(!p.Has("disable"), time.Duration(p.Int("retry-minutes", int(memguard.DefaultRetry/time.Minute)))*time.Minute)
	}
	var serial error
	if f.SetSerialSpeed != nil {
		if serial = f.SetSerialSpeed(sys.Get("console", "serial").Int("speed", 0)); serial != nil {
			serial = fmt.Errorf("system console serial: %w", serial)
		}
	}
	f.API.UseCertificate(sys.Get("services", "api").Str("certificate"))
	return errors.Join(
		f.SetHostname(sys.Str("host-name")),
		serial,
		engine.WriteFileAtomic(f.ResolvConf, []byte(resolv.String()), 0o644),
		f.API.Listen(listenAddrs(sys.Get("services", "api"), DefaultPort)),
		f.SSH.Listen(listenAddrs(ssh, DefaultSSHPort)),
	)
}

// Message returns the banner or message for logins, or "".
func Message(c *config.Node, name string) string {
	if m := c.Get("system", "login").Str(name); m != "" {
		return m + "\n"
	}
	return ""
}

// Ports lists the TCP ports on which the router offers services.
func Ports(root *config.Node) (out []string) {
	services := root.Get("system", "services")
	for name, port := range map[string]int{"api": DefaultPort, "ssh": DefaultSSHPort} {
		if s := services.Get(name); s.Has("enable") {
			out = append(out, strconv.Itoa(s.Int("port", port)))
		}
	}
	if slices.ContainsFunc(root.Get("system").Entries("certificate"), func(n *config.Node) bool { return n.Has("acme") && !n.Get("acme").Has("dns") }) {
		out = append(out, strconv.Itoa(ChallengePort))
	}
	return out
}

func listenAddrs(api *config.Node, def int) []string {
	if !api.Has("enable") {
		return nil
	}
	port := fmt.Sprint(api.Int("port", def))
	addrs := api.Strs("listen-address")
	if len(addrs) == 0 {
		return []string{net.JoinHostPort("", port)}
	}
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = net.JoinHostPort(a, port)
	}
	return out
}
