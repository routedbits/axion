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
	url := leaf("url", "Repository URL, https:// or git@host:path", schema.Func("<url>", func(s string) (string, error) {
		_, err := backup.ParseURL(s)
		return s, err
	}))
	url.Required = true
	password := leaf("password", "Password or access token for https", schema.Text)
	password.Secret = true
	private := leaf("private-key", "SSH private key for the login, instead of the generated one (see: load backup-key)", schema.Func("<openssh>", auth.CheckPrivateKey))
	private.Secret = true
	return []*schema.Node{{Name: "system", Help: "System settings: host name, users, and management services", Children: []*schema.Node{
		{Name: "backup", Help: "Git repository for backups of the configuration, in a directory named after the host-name", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			url,
			leaf("branch", "Branch, can be shared with other routers (default: main)", schema.Match("<branch>", `[A-Za-z0-9][A-Za-z0-9_-]*([./][A-Za-z0-9_-]+)*`)),
			leaf("username", "User name for https (default: git)", schema.Text),
			password,
			private,
			{Name: "host-key", Help: "Public SSH host keys of the server, in quotes", Kind: schema.LeafList, Type: schema.Func(`<"ssh-ed25519 AAAA...">`, auth.CheckKey)},
			{Name: "include-secrets", Help: "Include passwords and keys, readable by anyone with access to the repository", Kind: schema.Flag},
			{Name: "include-zones", Help: "Include the contents of DNS zones, readable by anyone with access to the repository", Kind: schema.Flag},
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
