// Package telemetry configures the log and where logs and metrics are sent.
package telemetry

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/metrics"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/telemetry"
	"github.com/routedbits/axion/internal/vrf"
)

// DefaultPort is where Prometheus can collect metrics, if that is enabled.
const DefaultPort = 9100

const (
	defaultInterval = 15 // seconds
	defaultHostname = "axion"
)

// Exporter sends logs and metrics to other systems.
type Exporter interface{ Configure(telemetry.Config) }

// Listener serves metrics.
type Listener = system.SecureListener

// Feature implements engine.Feature.
type Feature struct {
	Exporter Exporter
	Scrape   Listener
}

// Name implements engine.Feature.
func (Feature) Name() string { return "telemetry" }

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	leaf := schema.NewLeaf
	required := func(n *schema.Node) *schema.Node { n.Required = true; return n }
	secret := func(n *schema.Node) *schema.Node { n.Secret = true; return n }
	labels := func() *schema.Node {
		return &schema.Node{Name: "label", Help: "Additional label", Kind: schema.List,
			Type: schema.Match("<label>", `[a-zA-Z_][a-zA-Z0-9_]*`), Children: []*schema.Node{required(leaf("value", "Value of the label", schema.Text))}}
	}
	push := func(more ...*schema.Node) []*schema.Node {
		return append([]*schema.Node{
			required(leaf("url", "Push URL", schema.Func("<url>", checkURL))),
			leaf("tenant", "Tenant, sent as the header X-Scope-OrgID", schema.Text),
			leaf("username", "User name for basic authentication", schema.Text),
			secret(leaf("password", "Password for basic authentication", schema.Text)),
			secret(leaf("bearer-token", "Bearer token, instead of user name and password", schema.Text)),
			system.AuthorityRef(),
			system.ClientCertificateRef(),
			vrf.Selector(),
			labels(),
		}, more...)
	}
	selection := func() []*schema.Node {
		return []*schema.Node{
			leaf("level", "Minimum severity to send (default: info)", schema.Enum(logs.LevelNames...)),
			{Name: "source", Help: "Sources to send, such as kernel, bird, firewall, axion (default: all)", Kind: schema.LeafList, Type: schema.Name},
		}
	}
	return []*schema.Node{{Name: "telemetry", Help: "Logging, metrics, and sFlow", Children: []*schema.Node{
		{Name: "logging", Help: "Logging, local and to servers", Children: []*schema.Node{
			leaf("buffer-size", "Size of the local log in KiB (default: 1024)", schema.Uint(64, 64<<10)),
			{Name: "syslog", Help: "Syslog server (RFC 5424)", Kind: schema.List, Type: schema.Name, Children: append([]*schema.Node{
				required(leaf("address", "Name or address of the server", schema.Text)),
				leaf("port", "Port (default: 514, with tls: 6514)", schema.Uint(1, 65535)),
				leaf("transport", "Transport (default: udp)", schema.Enum(telemetry.UDP, telemetry.TCP, telemetry.TLS)),
				system.AuthorityRef(),
				system.ClientCertificateRef(),
				vrf.Selector(),
			}, selection()...)},
			{Name: "loki", Help: "Grafana Loki server", Kind: schema.List, Type: schema.Name, Children: push(selection()...)},
		}},
		{Name: "metrics", Help: "Metrics in the Prometheus format, for remote write and scraping", Children: []*schema.Node{
			{Name: "remote-write", Help: "Prometheus remote write server", Kind: schema.List, Type: schema.Name,
				Children: push(leaf("interval", "Seconds between samples (default: 15)", schema.Uint(5, 3600)))},
			{Name: "scrape", Help: "Metrics endpoint for Prometheus at /metrics, without authentication", Children: []*schema.Node{
				{Name: "enable", Help: "Accept connections", Kind: schema.Flag},
				{Name: "listen-address", Help: "Local addresses (default: all)", Kind: schema.LeafList, Type: schema.Address},
				leaf("port", fmt.Sprintf("TCP port (default: %d)", DefaultPort), schema.Uint(1, 65535)),
				system.CertificateRef("TLS certificate, enables encryption"),
			}},
		}},
	}}}
}

func checkURL(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return "", errors.New("not a http or https URL")
	}
	if u.User != nil {
		return "", errors.New("put user and password into their own settings")
	}
	if u.RawQuery != "" { // which may be a token, and is not treated as a secret
		return "", errors.New("the URL cannot have parameters after a question mark")
	}
	return s, nil
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	var errs []error
	t := c.Get("telemetry")
	needs := func(kind string, n *config.Node, what string) {
		for _, name := range []string{"certificate-authority", "client-certificate"} {
			if n.Has(name) {
				errs = append(errs, fmt.Errorf("telemetry %s %s: %s needs %s", kind, n.Key, name, what))
			}
		}
	}
	check := func(kind string, l []*config.Node) {
		for _, n := range l {
			switch {
			case n.Has("bearer-token") && (n.Has("username") || n.Has("password")):
				errs = append(errs, fmt.Errorf("telemetry %s %s: bearer-token and username exclude each other", kind, n.Key))
			case n.Has("username") != n.Has("password"):
				errs = append(errs, fmt.Errorf("telemetry %s %s: username and password belong together", kind, n.Key))
			}
			if u, _ := url.Parse(n.Str("url")); u != nil && u.Scheme == "http" && (n.Has("bearer-token") || n.Has("password")) {
				errs = append(errs, fmt.Errorf("telemetry %s %s: credentials need https", kind, n.Key))
			}
			if u, _ := url.Parse(n.Str("url")); u != nil && u.Scheme == "http" {
				needs(kind, n, "https")
			}
		}
	}
	for _, n := range t.Get("logging").Entries("syslog") {
		if n.Str("transport") != telemetry.TLS {
			needs("logging syslog", n, "transport tls")
		}
	}
	check("logging loki", t.Get("logging").Entries("loki"))
	check("metrics remote-write", t.Get("metrics").Entries("remote-write"))
	if err := system.CheckServerCertificate(c, t.Get("metrics", "scrape").Str("certificate")); err != nil {
		errs = append(errs, fmt.Errorf("telemetry metrics scrape %w", err))
	}
	return errs
}

// Check implements engine.Feature.
func (Feature) Check(context.Context, *config.Node) error { return nil }

// Ports lists the TCP ports that are open.
func Ports(root *config.Node) []string {
	if s := root.Get("telemetry", "metrics", "scrape"); s.Has("enable") {
		return []string{strconv.Itoa(s.Int("port", DefaultPort))}
	}
	return nil
}

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	f.Exporter.Configure(Translate(c))
	s := c.Get("telemetry", "metrics", "scrape")
	var listen []string
	for _, port := range Ports(c) {
		for _, a := range s.Strs("listen-address") {
			listen = append(listen, net.JoinHostPort(a, port))
		}
		if len(listen) == 0 {
			listen = []string{net.JoinHostPort("", port)}
		}
	}
	f.Scrape.UseCertificate(c.Get("telemetry", "metrics", "scrape").Str("certificate"))
	return f.Scrape.Listen(listen)
}

// Translate reads the destinations from a configuration.
func Translate(c *config.Node) telemetry.Config {
	log, met := c.Get("telemetry", "logging"), c.Get("telemetry", "metrics")
	out := telemetry.Config{
		Hostname:   cmp.Or(c.Get("system").Str("host-name"), defaultHostname),
		BufferSize: log.Int("buffer-size", logs.DefaultSize>>10) << 10,
	}
	secure := func(n *config.Node) outbound.TLS {
		return outbound.TLS{Authority: n.Str("certificate-authority"), Certificate: n.Str("client-certificate")}
	}
	endpoint := func(n *config.Node) telemetry.Endpoint {
		return telemetry.Endpoint{URL: n.Str("url"), Tenant: n.Str("tenant"), Username: n.Str("username"), Password: n.Str("password"), BearerToken: n.Str("bearer-token"), Instance: vrf.Selected(n), TLS: secure(n)}
	}
	labels := func(n *config.Node) (l []metrics.Label) {
		for _, x := range n.Entries("label") {
			l = append(l, metrics.Label{Name: x.Key, Value: x.Str("value")})
		}
		return l
	}
	selection := func(n *config.Node) telemetry.Selection {
		s := telemetry.Selection{Level: logs.Info, Sources: n.Strs("source")}
		if v := n.Str("level"); v != "" {
			_ = s.Level.UnmarshalText([]byte(v)) // validated by the schema
		}
		return s
	}
	for _, n := range log.Entries("syslog") {
		transport := cmp.Or(n.Str("transport"), telemetry.UDP)
		port := 514
		if transport == telemetry.TLS {
			port = 6514
		}
		out.Syslog = append(out.Syslog, telemetry.Syslog{Name: n.Key, Transport: transport, Instance: vrf.Selected(n), Secure: secure(n), Selection: selection(n),
			Address: net.JoinHostPort(n.Str("address"), strconv.Itoa(n.Int("port", port)))})
	}
	for _, n := range log.Entries("loki") {
		out.Loki = append(out.Loki, telemetry.Loki{Name: n.Key, Endpoint: endpoint(n), Selection: selection(n), Labels: labels(n)})
	}
	for _, n := range met.Entries("remote-write") {
		out.Prometheus = append(out.Prometheus, telemetry.RemoteWrite{Name: n.Key, Endpoint: endpoint(n), Labels: labels(n),
			Interval: time.Duration(n.Int("interval", defaultInterval)) * time.Second})
	}
	return out
}
