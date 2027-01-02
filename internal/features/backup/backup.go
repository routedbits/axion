// Package backup configures git repositories that get each configuration.
package backup

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	defaultHostname = "axion"
	defaultBranch   = "main"
)

// Feature implements engine.Feature.
type Feature struct {
	// Configure sets the destinations.
	Configure func([]backup.Destination)
}

// Name implements engine.Feature.
func (Feature) Name() string { return "backup" }

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	leaf := schema.NewLeaf
	url := leaf("url", "Repository, https:// or git@host:path", schema.Func("<url>", func(s string) (string, error) {
		_, err := backup.ParseURL(s)
		return s, err
	}))
	url.Required = true
	password := leaf("password", "Password or access token for https", schema.Text)
	password.Secret = true
	private := leaf("private-key", "SSH key that logs in to the server, in place of that of the router (see: load backup-key)", schema.Func("<openssh>", auth.CheckPrivateKey))
	private.Secret = true
	return []*schema.Node{{Name: "system", Help: "Host name, users and management services", Children: []*schema.Node{
		{Name: "backup", Help: "Git repository that gets each saved configuration, in a directory named like the host", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			url,
			leaf("branch", "Branch, which other routers may use too (default: main)", schema.Match("<branch>", `[A-Za-z0-9][A-Za-z0-9_-]*([./][A-Za-z0-9_-]+)*`)),
			leaf("username", "User for https (default: git)", schema.Text),
			password,
			private,
			{Name: "host-key", Help: "Public keys by which the router knows the server for ssh, in quotes", Kind: schema.LeafList, Type: schema.Func(`<"ssh-ed25519 AAAA...">`, auth.CheckKey)},
			{Name: "include-secrets", Help: "Also store passwords and keys; whoever can read the repository can use them", Kind: schema.Flag},
			{Name: "include-zones", Help: "Also store the contents of DNS zones; whoever can read the repository knows all names in them", Kind: schema.Flag},
			vrf.Selector(),
		}},
	}}}
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) (errs []error) {
	seen := map[string]string{}
	for _, d := range Translate(c) {
		if other, ok := seen[d.URL+" "+d.Branch]; ok {
			errs = append(errs, fmt.Errorf("system backup %s: %s uses the same branch", d.Name, other))
		}
		seen[d.URL+" "+d.Branch] = d.Name
		u, err := backup.ParseURL(d.URL)
		if err != nil {
			continue // reported by the schema
		}
		if u.Scheme == "ssh" && (d.Username != "" || d.Password != "") {
			errs = append(errs, fmt.Errorf("system backup %s: username and password are for https; with ssh the router uses a key", d.Name))
		}
		if u.Scheme == "https" && d.PrivateKey != "" {
			errs = append(errs, fmt.Errorf("system backup %s: private-key is for ssh", d.Name))
		}
		if u.Scheme == "https" && len(d.HostKeys) > 0 {
			errs = append(errs, fmt.Errorf("system backup %s: host-key is for ssh", d.Name))
		}
	}
	return errs
}

// Check implements engine.Feature.
func (Feature) Check(context.Context, *config.Node) error { return nil }

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	f.Configure(Translate(c))
	return nil
}

// Translate reads the destinations from a configuration.
func Translate(c *config.Node) (out []backup.Destination) {
	host := cmp.Or(c.Get("system").Str("host-name"), defaultHostname)
	for _, n := range c.Get("system").Entries("backup") {
		out = append(out, backup.Destination{
			Name: n.Key, URL: n.Str("url"), Branch: cmp.Or(n.Str("branch"), defaultBranch), Directory: strings.ToLower(host), Username: n.Str("username"), Password: n.Str("password"),
			PrivateKey: n.Str("private-key"), HostKeys: n.Strs("host-key"), IncludeSecrets: n.Has("include-secrets"), IncludeZones: n.Has("include-zones"), Instance: vrf.Selected(n), Hostname: host,
		})
	}
	return out
}
