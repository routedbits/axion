package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/bird"
	"github.com/jvoss/axion/internal/client"
	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/features/firewall"
	"github.com/jvoss/axion/internal/image"
	"github.com/jvoss/axion/internal/netif"
)

var operationalCommands []*command

func init() { // breaks the initialization cycle between commands and Shell
	operationalCommands = []*command{
		{name: "show", help: "Show information", sub: []*command{
			{name: "bgp", help: "BGP sessions", run: noArgs(showBGP)},
			{name: "configuration", help: "Active configuration", run: showConfiguration,
				complete: func(s *Shell, ctx context.Context, args []string) []config.Candidate {
					return s.completePath(ctx, nil, args)
				}},
			{name: "firewall", help: "Firewall counters", run: noArgs(showFirewall)},
			{name: "interfaces", help: "Interface state", run: noArgs(showInterfaces)},
			{name: "log", help: "System log", run: noArgs(showLog)},
			{name: "route", help: "Routing table", run: showRoute, complete: completeRoute},
			{name: "system", help: "System information", run: noArgs(showSystem), sub: []*command{
				{name: "commit", help: "Commit history", run: noArgs(showCommits)},
				{name: "disks", help: "Installation targets", run: noArgs(showDisks)},
				{name: "software", help: "Installed system images", run: noArgs(showSoftware)},
			}},
			{name: "wireguard", help: "WireGuard tunnels", run: noArgs(showWireGuard)},
		}},
		{name: "configure", help: "Enter configuration mode", run: noArgs(func(s *Shell, _ context.Context) error {
			s.configuring, s.path = true, nil
			return nil
		})},
		{name: "request", help: "Perform an action", sub: []*command{
			{name: "api-token", help: "Generate an API token", run: noArgs(requestToken)},
			{name: "system", help: "System actions", sub: []*command{
				{name: "install", help: "Install the system to a disk", run: requestInstall, complete: completeDisk},
				{name: "poweroff", help: "Turn the machine off", run: noArgs(func(s *Shell, ctx context.Context) error {
					return s.confirmed(ctx, "Power off the system?", "/v1/system/poweroff")
				})},
				{name: "reboot", help: "Restart the machine", run: noArgs(func(s *Shell, ctx context.Context) error {
					return s.confirmed(ctx, "Reboot the system?", "/v1/system/reboot")
				})},
				{name: "software", help: "Manage system images", sub: []*command{
					{name: "add", help: "Install an image into the unused slot", run: requestUpgrade,
						complete: hint("<url|file>", "Signed system image")},
					{name: "rollback", help: "Boot the other slot next time", run: noArgs(requestSoftwareRollback)},
				}},
			}},
			{name: "wireguard", help: "WireGuard helpers", sub: []*command{
				{name: "generate-keypair", help: "Generate a key pair", run: noArgs(requestKeyPair)},
			}},
		}},
		{name: "exit", help: "Log out", run: noArgs(func(*Shell, context.Context) error { return ErrExit })},
	}
}

func noArgs(f func(*Shell, context.Context) error) func(*Shell, context.Context, []string) error {
	return func(s *Shell, ctx context.Context, args []string) error {
		if len(args) > 0 {
			return fmt.Errorf("unexpected argument: %s", args[0])
		}
		return f(s, ctx)
	}
}

func hint(word, help string) func(*Shell, context.Context, []string) []config.Candidate {
	return func(_ *Shell, _ context.Context, args []string) []config.Candidate {
		if len(args) > 0 {
			return nil
		}
		return []config.Candidate{{Word: word, Help: help}}
	}
}

// table prints rows in aligned columns.
func (s *Shell) table(f func(row func(cells ...any))) {
	w := tabwriter.NewWriter(s.Out, 0, 8, 2, ' ', 0)
	f(func(cells ...any) {
		for i, c := range cells {
			if i > 0 {
				_, _ = io.WriteString(w, "\t")
			}
			_, _ = fmt.Fprint(w, c)
		}
		_, _ = io.WriteString(w, "\n")
	})
	_ = w.Flush()
}

func showBGP(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]bird.Session](ctx, s.Client, "/v1/bgp/sessions", nil)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		row("Neighbor", "AS", "State", "Since", "Family", "Received", "Active", "Advertised", "Description")
		for _, b := range l {
			if len(b.Families) == 0 {
				row(b.Neighbor, b.PeerAS, b.State, b.Since, "", "", "", "", b.Description)
			}
			for _, f := range b.Families {
				row(b.Neighbor, b.PeerAS, b.State, b.Since, f.Name, f.Imported+f.Filtered, f.Active, f.Exported, b.Description)
			}
		}
	})
	for _, b := range l {
		if b.LastError != "" {
			s.printf("%s: last error: %s\n", b.Neighbor, b.LastError)
		}
	}
	return nil
}

// display splits "| display <format>" off a command.
func display(args []string) (path []string, format string, err error) {
	i := slices.Index(args, "|")
	if i < 0 {
		return args, "text", nil
	}
	if p := args[i+1:]; len(p) == 2 && strings.HasPrefix("display", p[0]) && (p[1] == "set" || p[1] == "json") {
		return args[:i], p[1], nil
	}
	return nil, "", errors.New("supported here: | display set, | display json, | match <text>")
}

func showConfiguration(s *Shell, ctx context.Context, args []string) error {
	path, format, err := display(args)
	if err != nil {
		return err
	}
	return s.printConfig(ctx, "running", format, path)
}

func (s *Shell) printConfig(ctx context.Context, source, format string, path []string) error {
	out, err := s.Client.Config(ctx, source, format, path)
	if err == nil && format == "json" {
		out += "\n"
	}
	s.printf("%s", out)
	return err
}

func showFirewall(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]firewall.Counter](ctx, s.Client, "/v1/firewall/counters", nil)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		row("Filter", "Term", "Packets", "Bytes")
		for _, c := range l {
			row(c.Filter, c.Term, c.Packets, c.Bytes)
		}
	})
	return nil
}

func upDown(b bool) string {
	if b {
		return "up"
	}
	return "down"
}

func showInterfaces(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]netif.Link](ctx, s.Client, "/v1/interfaces", nil)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		row("Interface", "Admin", "Link", "MTU", "Rx packets", "Tx packets", "Errors", "Addresses")
		for _, i := range l {
			var addrs []string
			for _, a := range i.Addresses {
				addrs = append(addrs, a.String())
			}
			row(i.Name, upDown(i.Up), upDown(i.Carrier), i.MTU, i.RxPackets, i.TxPackets, i.RxErrors+i.TxErrors, strings.Join(addrs, " "))
		}
	})
	return nil
}

func showLog(s *Shell, ctx context.Context) error {
	out, err := client.Get[string](ctx, s.Client, "/v1/system/logs", nil)
	s.printf("%s", out)
	return err
}

func completeRoute(_ *Shell, _ context.Context, args []string) []config.Candidate {
	switch {
	case len(args) == 0:
		return []config.Candidate{{Word: "<address|prefix>", Help: "Best match for an address, or an exact prefix"}, {Word: "neighbor", Help: "Routes from a BGP neighbor"}}
	case args[len(args)-1] == "neighbor":
		return []config.Candidate{{Word: "<address>", Help: "Address of the neighbor"}}
	case len(args) == 1:
		return []config.Candidate{{Word: "neighbor", Help: "Routes from a BGP neighbor"}}
	}
	return nil
}

func showRoute(s *Shell, ctx context.Context, args []string) error {
	dest, neighbor := "", ""
	if len(args) > 0 && args[0] != "neighbor" {
		dest, args = args[0], args[1:]
	}
	if len(args) == 2 && args[0] == "neighbor" {
		neighbor, args = args[1], nil
	}
	if len(args) > 0 {
		return errors.New("usage: show route [<address|prefix>] [neighbor <address>]")
	}
	r, err := s.Client.Routes(ctx, dest, neighbor, 0)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		row("", "Prefix", "Protocol", "Pref", "Next hop", "LocPref", "MED", "AS path")
		for _, x := range r.Routes {
			mark := ""
			if x.Active {
				mark = "*"
			}
			hops := x.NextHops
			if x.Type != "unicast" {
				hops = []string{x.Type}
			}
			row(mark, x.Prefix, x.Protocol, x.Preference, strings.Join(hops, ", "), x.LocalPref, x.MED, strings.TrimSpace(x.ASPath+" "+x.Origin))
		}
	})
	if r.Truncated {
		s.printf("Only the first %d routes are shown.\n", len(r.Routes))
	}
	return nil
}

func showSystem(s *Shell, ctx context.Context) error {
	i, err := client.Get[api.Info](ctx, s.Client, "/v1/system", nil)
	if err != nil {
		return err
	}
	from := "ISO (not installed)"
	if i.Slot != "" {
		from = "slot " + i.Slot
	}
	s.table(func(row func(...any)) {
		row("Host name:", i.Hostname)
		row("Version:", i.Version)
		row("Kernel:", i.Kernel)
		row("Running from:", from)
		row("Uptime:", time.Duration(i.Uptime)*time.Second)
		row("Memory:", fmt.Sprintf("%d MiB, %d MiB available", i.MemoryTotal>>20, i.MemoryFree>>20))
		row("TLS fingerprint:", i.TLSFingerprint)
		if !i.CommitDeadline.IsZero() {
			row("Unconfirmed commit:", "will be rolled back at "+i.CommitDeadline.Format(time.DateTime))
		}
	})
	return nil
}

func showCommits(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]api.Commit](ctx, s.Client, "/v1/config/history", nil)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		for _, c := range l {
			row(c.ID, c.Time.Format(time.DateTime), c.User, c.Comment)
		}
	})
	return nil
}

func showDisks(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]api.Disk](ctx, s.Client, "/v1/system/disks", nil)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		row("Disk", "Size", "Model")
		for _, d := range l {
			row(d.Name, fmt.Sprintf("%d MiB", d.Size>>20), d.Model)
		}
	})
	return nil
}

func showSoftware(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]image.Slot](ctx, s.Client, "/v1/system/software", nil)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		s.printf("Running from the ISO, nothing is installed.\n")
		return nil
	}
	s.table(func(row func(...any)) {
		row("Slot", "Version", "Built", "State")
		for _, x := range l {
			version, built := "-", "-"
			if x.Manifest != nil {
				version, built = x.Manifest.Version, x.Manifest.Built.Format(time.DateTime)
			}
			var state []string
			for _, f := range []struct {
				on   bool
				name string
			}{{x.Running, "running"}, {x.Default, "default"}, {x.Next, "next boot"}, {x.Error != "", x.Error}} {
				if f.on {
					state = append(state, f.name)
				}
			}
			row(x.Name, version, built, strings.Join(state, ", "))
		}
	})
	return nil
}

func showWireGuard(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]netif.TunnelStatus](ctx, s.Client, "/v1/wireguard", nil)
	if err != nil {
		return err
	}
	for _, t := range l {
		s.printf("%s: port %d, public key %s\n", t.Name, t.ListenPort, t.PublicKey)
		for _, p := range t.Peers {
			seen := "never"
			if !p.LastHandshake.IsZero() {
				seen = p.LastHandshake.Format(time.DateTime)
			}
			s.printf("  peer %s\n    endpoint %s, last handshake %s, received %d bytes, sent %d bytes\n    allowed IPs %v\n",
				p.PublicKey, p.Endpoint, seen, p.RxBytes, p.TxBytes, p.AllowedIPs)
		}
	}
	return nil
}

func requestToken(s *Shell, ctx context.Context) error {
	t, err := client.Post[api.APIToken](ctx, s.Client, "/v1/system/api-token", nil)
	if err != nil {
		return err
	}
	s.printf("Token (shown only now): %s\nTo enable it:\n  set system services api token <name> class <class>\n  set system services api token <name> hash %s\n", t.Token, t.Hash)
	return nil
}

func requestKeyPair(s *Shell, ctx context.Context) error {
	k, err := client.Post[api.KeyPair](ctx, s.Client, "/v1/wireguard/keypair", nil)
	if err != nil {
		return err
	}
	s.printf("Private key: %s\nPublic key:  %s\n", k.PrivateKey, k.PublicKey)
	return nil
}

func (s *Shell) confirmed(ctx context.Context, question, path string) error {
	if !s.Confirm(question) {
		return nil
	}
	return s.Client.Do(ctx, http.MethodPost, path, nil, nil, nil)
}

func completeDisk(s *Shell, ctx context.Context, args []string) []config.Candidate {
	if len(args) > 0 {
		return nil
	}
	l, _ := client.Get[[]api.Disk](ctx, s.Client, "/v1/system/disks", nil) // only a convenience
	var out []config.Candidate
	for _, d := range l {
		out = append(out, config.Candidate{Word: d.Name, Help: fmt.Sprintf("%d MiB %s", d.Size>>20, d.Model)})
	}
	return out
}

func requestInstall(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: request system install <disk>")
	}
	if !s.Confirm(fmt.Sprintf("Everything on disk %s will be erased. Continue?", args[0])) {
		return nil
	}
	s.printf("Installing...\n")
	m, err := client.Post[image.Manifest](ctx, s.Client, "/v1/system/install", api.InstallRequest{Disk: args[0]})
	if err != nil {
		return err
	}
	s.printf("Version %s is installed on %s with the active configuration.\nRemove the ISO and reboot.\n", m.Version, args[0])
	return nil
}

func requestUpgrade(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: request system software add <url|file>")
	}
	r, err := s.Open(ctx, args[0])
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	var m image.Manifest
	if err := s.Client.Upgrade(ctx, r, &m); err != nil {
		return err
	}
	s.printf("Version %s is ready. It will be tried at the next reboot and kept if it works.\n", m.Version)
	return nil
}

func requestSoftwareRollback(s *Shell, ctx context.Context) error {
	m, err := client.Post[image.Manifest](ctx, s.Client, "/v1/system/software/rollback", nil)
	if err != nil {
		return err
	}
	s.printf("Version %s will be used after the next reboot.\n", m.Version)
	return nil
}

// OpenImage opens a file or an HTTP(S) URL.
func OpenImage(ctx context.Context, name string) (io.ReadCloser, error) {
	u, err := url.Parse(name)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return os.Open(name)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s: %s", name, resp.Status)
	}
	return resp.Body, nil
}
