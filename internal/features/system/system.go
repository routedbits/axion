// Package system configures the host name, DNS, users and the API service.
package system

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/jvoss/axion/internal/auth"
	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/engine"
	"github.com/jvoss/axion/internal/schema"
)

// DefaultPort is where the API listens.
const DefaultPort = 8443

// MetricsPort is where Prometheus can collect metrics.
const MetricsPort = 9100

// DefaultHostname is used when none is configured.
const DefaultHostname = "axion"

// Listener is the remote API endpoint.
type Listener interface {
	// Listen replaces the set of addresses that the API is reachable on.
	Listen(addrs []string) error
}

// Feature implements engine.Feature.
type Feature struct {
	SetHostname func(string) error
	ResolvConf  string // path
	API         Listener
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
		{Name: "name-server", Help: "DNS resolvers", Kind: schema.LeafList, Type: schema.Address},
		{Name: "login", Help: "User accounts", Children: []*schema.Node{
			{Name: "user", Help: "Account", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
				class(),
				{Name: "authentication", Help: "Credentials", Children: []*schema.Node{
					{Name: "encrypted-password", Help: "Hashed password", Kind: schema.Leaf, Secret: true, Type: schema.Func("<hash>", auth.CheckHash)},
					{Name: "plain-text-password", Help: "New password, stored as hash", Kind: schema.Leaf, Type: schema.Text,
						Transform: func(v string) (string, string, error) {
							h, err := auth.HashPassword(v)
							return "encrypted-password", h, err
						}},
				}},
			}},
		}},
		{Name: "services", Help: "Management services", Children: []*schema.Node{
			{Name: "api", Help: "HTTPS API", Children: []*schema.Node{
				{Name: "enable", Help: "Accept remote connections", Kind: schema.Flag},
				{Name: "listen-address", Help: "Local addresses (default: all)", Kind: schema.LeafList, Type: schema.Address},
				{Name: "port", Help: fmt.Sprintf("TCP port (default: %d)", DefaultPort), Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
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
	for _, u := range users {
		if u.Str("class") == auth.SuperUser.String() && u.Get("authentication").Has("encrypted-password") {
			return nil
		}
	}
	if len(users) == 0 {
		return nil
	}
	return []error{errors.New("system login: at least one user needs class super-user and a password, or nobody can administer this router")}
}

// Check implements engine.Feature.
func (Feature) Check(context.Context, *config.Node) error { return nil }

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	sys := c.Get("system")
	name := sys.Str("host-name")
	if name == "" {
		name = DefaultHostname
	}
	var resolv strings.Builder
	for _, s := range sys.Strs("name-server") {
		fmt.Fprintf(&resolv, "nameserver %s\n", s)
	}
	return errors.Join(
		f.SetHostname(name),
		engine.WriteFileAtomic(f.ResolvConf, []byte(resolv.String()), 0o644),
		f.API.Listen(listenAddrs(sys.Get("services", "api"))),
	)
}

// Ports lists the TCP ports on which the router offers services.
func Ports(root *config.Node) (out []string) {
	services := root.Get("system", "services")
	for name, port := range map[string]int{"api": DefaultPort, "metrics": MetricsPort} {
		if s := services.Get(name); s.Has("enable") {
			out = append(out, strconv.Itoa(s.Int("port", port)))
		}
	}
	return out
}

func listenAddrs(api *config.Node) []string {
	if !api.Has("enable") {
		return nil
	}
	port := fmt.Sprint(api.Int("port", DefaultPort))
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
