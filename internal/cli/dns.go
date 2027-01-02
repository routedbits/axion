package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/vrf"
)

func zonePath(server, zone string) string {
	return "/v1/dns/zones/" + url.PathEscape(server) + "/" + url.PathEscape(zone)
}

func showDNS(s *Shell, ctx context.Context) error {
	st, err := client.Get[dns.Status](ctx, s.Client, "/v1/dns", nil)
	if err != nil {
		return err
	}
	return s.show(st, func() {
		if len(st.Servers)+len(st.Unused) == 0 {
			s.printf("None.\n")
		}
		for i, x := range st.Servers {
			if i > 0 {
				s.printf("\n")
			}
			s.dnsServer(x)
		}
		if len(st.Unused) > 0 {
			if len(st.Servers) > 0 {
				s.printf("\n")
			}
			s.printf("Contents of zones that are not configured:\n")
			s.sorted([]field{{name: "  Zone"}, {name: "Server"}}, each(st.Unused, func(z dns.Stored) []string { return []string{"  " + z.Zone, z.Server} }))
		}
	})
}

func (s *Shell) dnsServer(x dns.ServerStatus) {
	color := map[string]string{dns.Answering: green, dns.Failed: red}[x.State]
	if color == "" {
		color = yellow
	}
	s.title(x.Name, "")
	join := func(l []netip.Addr) string {
		var out []string
		for _, a := range l {
			out = append(out, a.String())
		}
		return strings.Join(out, " ")
	}
	announced := ""
	if len(x.ServiceAddresses) > 0 {
		announced = map[bool]string{false: "no", true: "yes"}[x.Announced]
	}
	failures := ""
	if x.Failures > 0 {
		failures = strconv.Itoa(x.Failures)
	}
	s.facts([][2]string{{"State", lasts(s.paint(color, x.State), since(x.Since))}, {"Instance", cmp.Or(x.Instance, vrf.Default)}, {"Addresses", join(x.Addresses)}, {"Service addresses", join(x.ServiceAddresses)}, {"Announced", announced}, {"Failures", failures}, {"Problem", x.Problem}})
	if len(x.Zones) == 0 {
		return
	}
	s.printf("\n")
	s.sorted([]field{{name: "  Zone"}, {name: "State"}, {name: "Changed", rank: 2}, {name: "Signed until", rank: 4}, checksum}, each(x.Zones, func(z dns.ZoneStatus) []string {
		changed, sum := none, none
		if c := z.Contents; c != nil {
			changed, sum = ago(c.Time), c.SHA256
		}
		return []string{"  " + z.Name, zoneState(z), changed, signedUntil(z), sum}
	}))
}

func zoneState(z dns.ZoneStatus) string {
	old := ""
	if z.Problem != "" { // with the newest ones
		old = ", old contents"
	}
	switch c := z.Contents; {
	case c == nil:
		return "no contents"
	case z.Loaded && len(c.Edited) > 0:
		return "edited" + old
	case z.Loaded:
		return "loaded" + old
	case z.Problem != "":
		return "old contents"
	}
	return "not loaded"
}

func signedUntil(z dns.ZoneStatus) string {
	switch {
	case !z.Signed:
		return "not signed"
	case z.SignaturesUntil.IsZero():
		return none
	}
	return z.SignaturesUntil.UTC().Format(time.DateOnly)
}

// showZoneDetails has the reasons for the state of a zone.
func showZoneDetails(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: show dns zone <server> <zone>")
	}
	st, err := client.Get[dns.Status](ctx, s.Client, "/v1/dns", nil)
	if err != nil {
		return err
	}
	for _, x := range st.Servers {
		for _, z := range x.Zones {
			if x.Name != args[0] || z.Name != args[1] {
				continue
			}
			return s.show(z, func() {
				facts := [][2]string{{"State", zoneState(z)}, {"Signed until", signedUntil(z)}}
				if c := z.Contents; c != nil {
					facts = append(facts, [][2]string{{"Changed", utc(c.Time)}, {"User", c.User}, {"SHA-256", c.SHA256}, {"Changed here", strings.Join(c.Edited, ", ")}}...)
				}
				s.title(z.Name, " on "+x.Name)
				s.facts(append(facts, [2]string{"Problem", z.Problem}))
			})
		}
	}
	return fmt.Errorf("there is no zone %s on a server %s", args[1], args[0])
}

func showDNSKeys(s *Shell, ctx context.Context) error {
	type zone struct {
		dns.Stored
		Keys []dns.KeyStatus `json:"keys"`
	}
	st, err := client.Get[dns.Status](ctx, s.Client, "/v1/dns", nil)
	if err != nil {
		return err
	}
	l := []zone{}
	for _, x := range st.Servers {
		for _, z := range x.Zones {
			if z.Signed {
				l = append(l, zone{dns.Stored{Server: x.Name, Zone: z.Name}, z.Keys})
			}
		}
	}
	return s.show(l, func() {
		if len(l) == 0 {
			s.printf("None.\n")
		}
		for i, z := range l {
			if i > 0 {
				s.printf("\n")
			}
			s.title(z.Zone, " on "+z.Server)
			for _, k := range z.Keys {
				s.printf("  Key %s\n", k.Name)
				s.facts([][2]string{{"  State", map[bool]string{false: "only published", true: "signs"}[k.Signs]}, {"  Tag", fmt.Sprint(k.Tag)}, {"  Role", k.Role}, {"  Algorithm", k.Algorithm}, {"  DS", k.DS}})
			}
		}
	})
}

var versionOptions = options{{name: "version", value: "<number>", help: "Earlier contents: 1 is the version before the present one"}}

func showZone(s *Shell, ctx context.Context, args []string) error {
	o, names, err := versionOptions.parse(args, 2)
	if err != nil {
		return err
	}
	if len(names) != 2 {
		return errors.New("usage: show dns contents <server> <zone> [version <number>]")
	}
	text, err := client.Get[string](ctx, s.Client, zonePath(names[0], names[1]), url.Values{"version": {o["version"]}})
	if err != nil {
		return err
	}
	return s.show(struct {
		dns.Stored
		Contents string `json:"contents"`
	}{dns.Stored{Server: names[0], Zone: names[1]}, text}, func() {
		// Somebody may have put more than text into a comment.
		s.printf("%s", strings.Map(func(r rune) rune {
			if r < ' ' && r != '\n' && r != '\t' || r >= 0x7f && r < 0xa0 {
				return -1
			}
			return r
		}, text))
	})
}

func showZoneHistory(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: show dns history <server> <zone>")
	}
	l, err := client.Get[[]dns.Version](ctx, s.Client, zonePath(args[0], args[1])+"/history", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		rows := each(l, func(v dns.Version) []string {
			return []string{"", utc(v.Time), cmp.Or(v.User, none), count(uint64(v.Size)), strconv.Itoa(len(v.Edited)), v.SHA256}
		})
		for i := range rows {
			rows[i][0] = strconv.Itoa(i)
		}
		s.list([]field{{name: "Version", right: true}, {name: "Time"}, {name: "User"}, {name: "Bytes", right: true, rank: 4}, {name: "Edited", right: true, rank: 5}, checksum}, rows)
	})
}

func (s *Shell) zoneChanged(z api.ZoneChange, err error) error {
	if err != nil {
		return err
	}
	if !z.Changed {
		s.printf("The zone has these contents already.\n")
		return nil
	}
	s.printf("load complete\nSHA-256: %s\n", z.SHA256)
	return nil
}

func loadZone(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: request dns load <server> <zone>")
	}
	s.printf("[Paste the zone. Type ^D at a new line to end input]\n")
	in, err := s.ReadBlock()
	if err != nil {
		return err
	}
	var z api.ZoneChange
	err = s.Client.Do(ctx, http.MethodPut, zonePath(args[0], args[1]), nil, strings.NewReader(in), &z)
	return s.zoneChanged(z, err)
}

func rollbackZone(s *Shell, ctx context.Context, args []string) error {
	n := 1
	if len(args) == 3 {
		var err error
		if n, err = strconv.Atoi(args[2]); err != nil {
			return fmt.Errorf("%s is not a number", args[2])
		}
	} else if len(args) != 2 {
		return errors.New("usage: request dns rollback <server> <zone> [<version>]")
	}
	z, err := client.Post[api.ZoneChange](ctx, s.Client, zonePath(args[0], args[1])+"/rollback", api.ZoneRollbackRequest{Version: n})
	return s.zoneChanged(z, err)
}

// changeRecords sends one record. Everything behind its type is the value, like in a zone.
func changeRecords(c dns.Change) func(*Shell, context.Context, []string) error {
	return func(s *Shell, ctx context.Context, args []string) error {
		usage := "usage: request dns record " + string(c) + " <server> <zone> <name> <type>"
		if c == dns.DeleteRecords && len(args) != 4 {
			return errors.New(usage)
		}
		if c != dns.DeleteRecords && len(args) < 5 {
			return errors.New(usage + " [ttl <seconds>] <value>")
		}
		q := api.RecordsRequest{Change: c, Records: dns.Records{Name: args[2], Type: args[3]}}
		if value := args[4:]; len(value) > 0 {
			if len(value) > 2 && value[0] == "ttl" {
				n, err := strconv.ParseUint(value[1], 10, 32)
				if err != nil {
					return fmt.Errorf("%s is not a number of seconds", value[1])
				}
				ttl := uint32(n)
				q.TTL, value = &ttl, value[2:]
			}
			q.Values.Values = []string{zoneText(args[3], value)}
		}
		z, err := client.Post[api.ZoneChange](ctx, s.Client, zonePath(args[0], args[1])+"/records", q)
		return s.zoneChanged(z, err)
	}
}

// zoneText puts quotes around words again, which the command line has removed.
func zoneText(kind string, words []string) string {
	var out []string
	for _, w := range words {
		if strings.EqualFold(kind, "TXT") || w == "" || strings.ContainsAny(w, " \t;()\"") {
			w = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(w) + `"`
		}
		out = append(out, w)
	}
	return strings.Join(out, " ")
}

func completeRecord(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	switch len(args) {
	case 0, 1:
		return completeZone(false)(s, ctx, args)
	case 2:
		return []config.Candidate{{Word: "<name>", Help: "Name in the zone, @ for the zone itself"}}
	case 3:
		for _, t := range []string{"A", "AAAA", "CAA", "CNAME", "MX", "NS", "PTR", "SRV", "TXT"} {
			out = append(out, config.Candidate{Word: t, Help: "Type of the record"})
		}
	}
	return out
}

func deleteZone(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: request dns delete <server> <zone>")
	}
	if !s.Confirm("Delete the contents with all earlier versions?") {
		return nil
	}
	return s.Client.Do(ctx, http.MethodDelete, zonePath(args[0], args[1]), nil, nil, nil)
}

// completeVersion offers the options behind a server and a zone.
func completeVersion(s *Shell, ctx context.Context, args []string) []config.Candidate {
	if len(args) < 2 {
		return completeZone(false)(s, ctx, args)
	}
	return versionOptions.completer(nil)(s, ctx, args[2:])
}

// completeZone offers servers, and then their zones: those that are configured, or those
// with contents that nobody needs.
func completeZone(unused bool) func(*Shell, context.Context, []string) []config.Candidate {
	return func(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
		if len(args) > 1 {
			return nil
		}
		st, _ := client.Get[dns.Status](ctx, s.Client, "/v1/dns", nil) // only a convenience
		var zones []dns.Stored
		if unused {
			zones = st.Unused
		} else {
			for _, x := range st.Servers {
				for _, z := range x.Zones {
					zones = append(zones, dns.Stored{Server: x.Name, Zone: z.Name})
				}
			}
		}
		seen := map[string]bool{}
		for _, z := range zones {
			word, help := z.Server, "DNS server"
			if len(args) == 1 {
				if z.Server != args[0] {
					continue
				}
				word, help = z.Zone, "Zone"
			}
			if !seen[word] {
				seen[word] = true
				out = append(out, config.Candidate{Word: word, Help: help})
			}
		}
		return out
	}
}
