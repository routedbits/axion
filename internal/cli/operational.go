package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"github.com/routedbits/axion/internal/clock"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/memguard"
	"github.com/routedbits/axion/internal/packages"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
)

var operationalCommands []*command

func init() { // breaks the initialization cycle between commands and Shell
	operationalCommands = []*command{
		{name: "show", help: "Show information", sub: []*command{
			{name: "bgp", help: "BGP sessions", run: showBGP, data: true, options: bgpOptions, complete: bgpOptions.completer(nil), sub: []*command{
				{name: "summary", help: "All sessions, and totals", run: showBGPSummary, data: true, options: bgpOptions, complete: bgpOptions.completer(nil)},
				{name: "neighbor", help: "Session with one neighbor, or with all of them", run: showNeighbor, data: true, options: neighborOptions, complete: completeShowNeighbor},
			}},
			{name: "configuration", help: "Active configuration", run: showConfiguration,
				complete: func(s *Shell, ctx context.Context, args []string) []config.Candidate {
					return s.completePath(ctx, nil, args)
				}},
			{name: "bmp", help: "Connections to BMP collectors", run: noArgs(showBMP), data: true, sub: []*command{
				{name: "station", help: "Connection to one collector, or to all of them: addresses, amount of data, errors", run: showStation, data: true, complete: completeStation},
			}},
			{name: "rpki", help: "Connections to RPKI caches", run: noArgs(showRPKI), data: true, sub: []*command{
				{name: "prefixes", help: "Which AS may announce which prefixes, or only what counts for one address or prefix", run: showOrigins, data: true, options: originOptions, complete: originOptions.completer(completeOrigin)},
				{name: "server", help: "Connection to one cache, or to all of them: timers, protocol, amount of data", run: showCache, data: true, complete: completeCache},
			}},
			{name: "dhcp", help: "Addresses from DHCP servers", run: noArgs(showDHCP), data: true, sub: []*command{
				{name: "relay", help: "Messages passed between hosts and DHCP servers", run: noArgs(showDHCPRelay), data: true},
			}},
			{name: "dns", help: "DNS servers and their zones", run: noArgs(showDNS), data: true, sub: []*command{
				{name: "contents", help: "Contents of a zone, as somebody has sent them", run: showZone, ready: atLeast(2), data: true, options: versionOptions, complete: completeVersion},
				{name: "history", help: "Versions of the contents of a zone", run: showZoneHistory, ready: atLeast(2), data: true, complete: completeZone(false)},
				{name: "keys", help: "Keys that sign zones, and the DS records for the zones above", run: noArgs(showDNSKeys), data: true},
			}},
			{name: "firewall", help: "Filters: what each term does, and how many packets it has matched", run: noArgs(func(s *Shell, ctx context.Context) error { return showFirewall(s, ctx, scope{}) }), data: true,
				sub: append(scoped(true, showFirewall), &command{name: "rules", help: "Rules in the kernel", run: noArgs(showText("/v1/firewall/rules"))})},
			{name: "instances", help: "Routing instances (VRF)", run: noArgs(showInstances), data: true},
			{name: "interfaces", help: "Interface state", run: showInterfaces, data: true, complete: completeInterface, sub: []*command{
				{name: "addresses", help: "Addresses of all interfaces", run: noArgs(showAddresses), data: true},
				{name: offload, help: offloadHelp, run: noArgs(func(s *Shell, ctx context.Context) error { return showOffload(s, ctx, "") }), data: true},
				{name: "router-advertisement", help: "Interfaces where hosts are told about this router", run: noArgs(showAdvertisements), data: true},
				{name: pluggables, help: "Modules in all interfaces: type, light levels, temperature", run: noArgs(func(s *Shell, ctx context.Context) error { return showPluggables(s, ctx, "") }), data: true},
			}},
			{name: "maintenance", help: "What is out of service for maintenance, and how much is still in use", run: noArgs(showMaintenance), data: true},
			{name: "lldp", help: "What the other ends of cables say about themselves", sub: []*command{
				{name: "neighbors", help: "Who is connected where", run: noArgs(showLLDP(false)), data: true, sub: []*command{
					{name: "detail", help: "Also descriptions and addresses", run: noArgs(showLLDP(true)), data: true},
				}},
			}},
			{name: "log", help: "Messages of the kernel, BIRD and the system", run: showLog, data: true, options: logOptions, complete: logOptions.completer(nil)},
			{name: "mac-addresses", help: "Hosts behind members of bridges and ends of VXLAN, or only an interface or address", run: showMACs, data: true, complete: completeInterface},
			{name: "metrics", help: "State as Prometheus metrics", run: noArgs(showText("/v1/metrics"))},
			{name: "nat", help: "Rules that translate addresses", run: noArgs(showNAT), data: true, sub: []*command{
				{name: "translations", help: "Active translations, or only those with an address or prefix", run: showTranslations, data: true, complete: hint("<address|prefix>", "Address before or after the translation")},
			}},
			{name: "neighbors", help: "Hosts on connected networks (ARP, ND)", run: noArgs(showNeighbors), data: true},
			{name: "route", help: "Routing table", run: showRoute("", "", routeOptions), data: true, options: routeOptions, complete: routeOptions.completer(completeRoute), sub: []*command{
				{name: "advertised", help: "Routes that are sent to a neighbor", run: showRoute(bird.Advertised, "", routeOptions), ready: func(args []string) bool { return routeOptions.has(args, "neighbor") }, data: true, options: routeOptions, complete: routeOptions.completer(completeRoute)},
				{name: "bgp", help: "Routes from BGP, also by AS path, community and RPKI state", run: showRoute("", bird.BGP, bgpRouteOptions), data: true, options: bgpRouteOptions, complete: bgpRouteOptions.completer(completeRoute)},
				{name: "checks", help: "Whether the gateways of static routes answer", run: noArgs(showGateways), data: true},
				{name: "filtered", help: "Routes that an import policy has rejected (needs keep-filtered)", run: showRoute(bird.Filtered, "", routeOptions), data: true, options: routeOptions, complete: routeOptions.completer(completeRoute)},
				{name: "received", help: "Routes as a neighbor sent them, before any policy (needs keep-filtered)", run: showRoute(bird.Received, "", routeOptions), ready: func(args []string) bool { return routeOptions.has(args, "neighbor") }, data: true, options: routeOptions, complete: routeOptions.completer(completeRoute)},
				{name: "summary", help: "Size of the routing tables", run: noArgs(showRouteSummary), data: true},
			}},
			{name: "speed-test", help: "Server against which others measure their throughput, and the last tests", run: noArgs(showSpeedTest), data: true},
			{name: "sflow", help: "Samples of the traffic for collectors", run: noArgs(showSFlow), data: true},
			{name: "system", help: "System information", run: noArgs(showSystem), data: true, sub: []*command{
				{name: "certificates", help: "Certificates and how long they are valid", run: noArgs(showCertificates), data: true},
				{name: "certificate-authorities", help: "Private certificate authorities that this router trusts", run: noArgs(showAuthorities), data: true},
				{name: "backup", help: "Copies of the configuration in git repositories", run: noArgs(showBackup), data: true},
				{name: "dynamic-dns", help: "Names in DNS that follow the addresses of this router", run: noArgs(showDynamicDNS), data: true},
				{name: "commit", help: "Commit history, or what one commit changed", run: showCommits, data: true, complete: completeCommits},
				{name: "configuration-lock", help: "Who has locked the configuration", run: noArgs(showLock), data: true},
				{name: "lockout", help: "Failed logins, and which addresses may not try for a while", run: noArgs(showLockouts), data: true},
				{name: "rollback", help: "What would change with an earlier configuration, or between two", run: showRollback, data: true, complete: completeRollback},
				{name: "clock", help: "Time, and how well it follows the NTP servers", run: noArgs(showClock), data: true},
				{name: "guest-agent", help: "What the host of this virtual machine may do, and has asked for", run: noArgs(showGuest), data: true},
				{name: "cpu", help: "What the processors do, each of them, now and over the last minutes", run: noArgs(showCPU), data: true},
				{name: "processes", help: "All processes, the busiest first", run: noArgs(showProcesses), data: true},
				{name: "memory", help: "Memory, and what was done to protect it", run: noArgs(showMemory), data: true},
				{name: "packages", help: "Software in the image: versions and licenses", run: noArgs(showPackages), data: true},
				{name: "services", help: "Processes and parts of the management daemon, and their health; one of them with its log", run: showServices, data: true, complete: completeService},
				{name: "hardware", help: "Manufacturer, model, firmware, processor and network cards; serial numbers for operators", run: noArgs(showHardware), data: true},
				{name: "disks", help: "Installation targets", run: noArgs(showDisks), data: true},
				{name: "version", help: "Version of axion and its main parts", run: noArgs(showVersion), data: true},
				{name: "software", help: "Installed system images", run: noArgs(showSoftware), data: true},
			}},
			{name: "users", help: "Who is logged in, and from where", run: noArgs(showUsers), data: true},
			{name: "vrrp", help: "Addresses that this router shares with others, and who has them", run: noArgs(showVRRP(false)), data: true, sub: []*command{
				{name: "detail", help: "Also priorities, and why the state has changed", run: noArgs(showVRRP(true)), data: true},
			}},
			{name: "wireguard", help: "WireGuard tunnels", run: noArgs(showWireGuard), data: true},
		}},
		{name: "monitor", help: "Watch the router in real time", run: noArgs(monitorAll), sub: []*command{
			{name: "bgp", help: "Sessions and update rates", run: noArgs(monitorBGP)},
			{name: "firewall", help: "Packet rates of the terms", run: noArgs(func(s *Shell, ctx context.Context) error { return monitorFirewall(s, ctx, scope{}) }), sub: scoped(false, monitorFirewall)},
			{name: "interfaces", help: "Bandwidth", run: monitorInterfaces, complete: completeCard},
			{name: "log", help: "Messages as they arrive", run: monitorLog, data: true, options: logOptions, complete: logOptions.completer(nil)},
			{name: "traffic", help: "Packets on an interface (tcpdump)", run: monitorTraffic, ready: atLeast(1), options: trafficOptions, complete: trafficOptions.after(completeCard)},
		}},
		{name: "ping", help: "Check whether a host answers", run: ping, ready: atLeast(1), data: true, options: pingOptions, complete: pingOptions.after(hint("<host>", "Name or address"))},
		{name: "traceroute", help: "Show the path to a host", run: traceroute, ready: atLeast(1), data: true, options: traceOptions, complete: traceOptions.after(hint("<host>", "Name or address"))},
		{name: "mtr", help: "Watch the path to a host", run: mtr, ready: atLeast(1), data: true, options: traceOptions, complete: traceOptions.after(hint("<host>", "Name or address"))},
		{name: "clear", help: "Reset something", sub: []*command{
			{name: "bgp", help: "BGP sessions", sub: []*command{
				{name: "neighbor", help: "Restart the session with a neighbor", run: clearBGP, ready: atLeast(1), options: clearOptions, complete: clearOptions.after(completeNeighbor)},
			}},
			{name: "bmp", help: "Connections to BMP collectors", sub: []*command{
				{name: "station", help: "Connect to a collector anew and send it all routes again", run: clearStation, ready: atLeast(1), complete: completeStation},
			}},
			{name: "neighbors", help: "Forget hosts on connected networks (ARP, ND), until they are needed again", run: clearNeighbors, ready: atLeast(1), options: hostOptions, complete: hostOptions.completer(completeHost)},
			{name: "rpki", help: "Connections to RPKI caches", sub: []*command{
				{name: "server", help: "Connect to a cache anew and load its data again", run: clearCache, ready: atLeast(1), complete: completeCache},
			}},
			{name: "system", help: "System state", sub: []*command{
				{name: "configuration-lock", help: "Let others change the configuration again, whoever has locked it", run: noArgs(clearLock)},
				{name: "lockout", help: "Let an address log in again, or all without one", run: clearLockout, complete: completeLockout},
			}},
		}},
		{name: "configure", help: "Enter configuration mode", run: noArgs(runConfigure), sub: []*command{
			{name: "exclusive", help: "Lock the configuration, so that nobody else can change it meanwhile", run: noArgs(runExclusive)},
		}},
		{name: "request", help: "Perform an action", sub: []*command{
			{name: "api-token", help: "Generate an API token", run: noArgs(requestToken), data: true},
			{name: "dns", help: "Contents of zones", sub: []*command{
				{name: "load", help: "Replace the contents of a zone, from the terminal", run: loadZone, ready: atLeast(2), complete: completeZone(false)},
				{name: "rollback", help: "Return to earlier contents of a zone, the previous ones without a version", run: rollbackZone, ready: atLeast(2), complete: completeZone(false)},
				{name: "record", help: "Change single records until somebody sends the whole zone again", sub: []*command{
					{name: "set", help: "Replace all records with this name and type by one", run: changeRecords(dns.SetRecords), ready: atLeast(5), complete: completeRecord},
					{name: "add", help: "Add a record to those with this name and type", run: changeRecords(dns.AddRecords), ready: atLeast(5), complete: completeRecord},
					{name: "delete", help: "Delete all records with this name and type", run: changeRecords(dns.DeleteRecords), ready: atLeast(4), complete: completeRecord},
				}},
				{name: "delete", help: "Forget the contents of a zone that is not configured", run: deleteZone, ready: atLeast(2), complete: completeZone(true)},
			}},
			{name: "maintenance", help: "Take the router or a BGP neighbor out of service and back", sub: []*command{
				{name: "start", help: "Move traffic away while all sessions stay up; again for another text or end", run: maintain("start", startOptions), options: startOptions, complete: startOptions.completer(nil)},
				{name: "shutdown", help: "Close the sessions of what is in maintenance", run: maintain("shutdown", maintenanceOptions), options: maintenanceOptions, complete: maintenanceOptions.completer(nil)},
				{name: "stop", help: "Return to service", run: maintain("stop", maintenanceOptions), options: maintenanceOptions, complete: maintenanceOptions.completer(nil)},
			}},
			{name: "speed-test", help: "Measure the throughput to a host that runs an iperf3 server", run: speedTest, ready: atLeast(1), data: true, options: speedOptions, complete: speedOptions.after(hint("<host>", "Name or address"))},
			{name: "system", help: "System actions", sub: []*command{
				{name: "backup", help: "Manage copies of the configuration", sub: []*command{
					{name: "push", help: "Push to a git repository now", run: pushBackup, ready: atLeast(1), complete: completeBackup},
				}},
				{name: "dynamic-dns", help: "Manage names in DNS that follow the addresses of this router", sub: []*command{
					{name: "update", help: "Compare a name with its provider now", run: updateDynamicDNS, ready: atLeast(1), complete: completeDynamicDNS},
				}},
				{name: "certificate", help: "Manage certificates", sub: []*command{
					{name: "renew", help: "Obtain a certificate now", run: renewCertificate, ready: atLeast(1), complete: completeCertificate},
				}},
				{name: "install", help: "Install the system to a disk", run: requestInstall, ready: atLeast(1), complete: completeDisk},
				{name: "logout", help: "End logins of others", sub: []*command{
					{name: "session", help: "One login, by its ID in: show users", run: logoutSession, ready: atLeast(1), complete: completeLogin(false)},
					{name: "user", help: "All logins of a user, but not your own one", run: logoutUser, ready: atLeast(1), complete: completeLogin(true)},
				}},
				{name: "poweroff", help: "Turn the machine off", run: noArgs(func(s *Shell, ctx context.Context) error {
					return s.confirmed(ctx, "Power off the system?", "/v1/system/poweroff")
				})},
				{name: "reboot", help: "Restart the machine", run: noArgs(func(s *Shell, ctx context.Context) error {
					return s.confirmed(ctx, "Reboot the system?", "/v1/system/reboot")
				})},
				{name: "resume-bgp", help: "Start BGP and RPKI again after they were stopped for want of memory", run: noArgs(func(s *Shell, ctx context.Context) error {
					return s.Client.Do(ctx, http.MethodPost, "/v1/system/memory/resume", nil, nil, nil)
				})},
				{name: "clock", help: "Manage the clock", sub: []*command{
					{name: "set", help: "Set date and time by hand", run: requestClock, ready: atLeast(1), complete: hint("<yyyy-mm-dd hh:mm:ss>", "Time in UTC, or like 2026-12-30T14:05:00+01:00")},
				}},
				{name: "service", help: "Manage services", sub: []*command{
					{name: "restart", help: "Restart a process, or a part of the management daemon", run: restartService, ready: atLeast(1), complete: completeService},
				}},
				{name: "software", help: "Manage system images", sub: []*command{
					{name: "add", help: "Install an image into the unused slot", run: requestUpgrade, ready: atLeast(1),
						options: softwareOptions, complete: softwareOptions.after(hint("<url|file|->", "Signed system image; - reads it from the standard input"))},
					{name: "boot", help: "Select the slot for the next start", run: requestBoot, ready: atLeast(1), complete: hint("<a|b>", "The other slot is tried once and kept if it works, the running one cancels that")},
					{name: "rollback", help: "Boot the other slot next time", run: noArgs(requestSoftwareRollback)},
				}},
			}},
			{name: "wireguard", help: "WireGuard helpers", sub: []*command{
				{name: "generate-keypair", help: "Generate a key pair", run: noArgs(requestKeyPair), data: true},
			}},
		}},
		{name: "help", help: "Manual of this router", run: help, complete: completeHelp},
		{name: "man", help: "The same as help", run: help, complete: completeHelp},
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

// display splits "| display <format>" off a command.
func display(args []string) (path []string, format string, err error) {
	i := slices.Index(args, "|")
	if i < 0 {
		return args, "text", nil
	}
	if p := args[i+1:]; len(p) == 2 && strings.HasPrefix("display", p[0]) && (p[1] == "set" || p[1] == "json") {
		return args[:i], p[1], nil
	}
	return nil, "", errors.New("supported here: | display set, | display json, | display request, | match <text>")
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

func showSystem(s *Shell, ctx context.Context) error {
	i, err := client.Get[api.Info](ctx, s.Client, "/v1/system", nil)
	if err != nil {
		return err
	}
	from := "ISO (not installed)"
	switch {
	case i.Slot != "":
		from = "slot " + i.Slot
	case i.Container:
		from = "container image"
	}
	return s.show(i, func() {
		s.table(func(row func(...any)) {
			row("Host name:", strings.TrimSuffix(i.Hostname+"."+i.Domain, "."))
			if m := i.Machine.String(); m != "" {
				row("Machine:", m)
			}
			row("Version:", i.Version)
			row("Kernel:", i.Kernel)
			row("Running from:", from)
			row("Uptime:", time.Duration(i.Uptime)*time.Second)
			row("CPU:", fmt.Sprintf("%d, %.0f%% busy, load %.2f", i.CPUs, i.CPUPercent, i.Load))
			row("Memory:", fmt.Sprintf("%d MiB, %d MiB available", i.MemoryTotal>>20, i.MemoryFree>>20))
			if i.SwapTotal > 0 {
				row("Compressed swap:", fmt.Sprintf("%d MiB, %d MiB used", i.SwapTotal>>20, (i.SwapTotal-i.SwapFree)>>20))
			}
			row("TLS fingerprint:", i.TLSFingerprint)
			row("SSH host key:", i.SSHFingerprint)
			if !i.CommitDeadline.IsZero() {
				row("Unconfirmed commit:", "will be rolled back at "+i.CommitDeadline.Format(time.DateTime))
			}
		})
	})
}

func showGateways(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]gateway.Status](ctx, s.Client, "/v1/routes/checks", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		if len(l) == 0 {
			s.printf("No static route has a check.\n")
			return
		}
		s.table(func(row func(...any)) {
			row("Address", "Interface", "Instance", "State", "For", optional(1, "Last answer"), "Lost", "Sent")
			for _, g := range l {
				state, rtt := s.paint(green, "answers"), "-"
				if !g.Up {
					state = s.paint(red, "no answer")
				}
				if g.RTT > 0 {
					rtt = fmt.Sprintf("%.2f ms", g.RTT)
				}
				row(g.Address, cmp.Or(g.Interface, "-"), cmp.Or(g.Instance, "default"), state, age(g.Since.UTC().Format(time.RFC3339)), rtt, g.Lost, g.Sent)
			}
		})
	})
}

func showClock(s *Shell, ctx context.Context) error {
	c, err := client.Get[clock.Status](ctx, s.Client, "/v1/system/clock", nil)
	if err != nil {
		return err
	}
	return s.show(c, func() {
		s.printf("Time    %s\n", c.Now.UTC().Format("2006-01-02 15:04:05 MST"))
		if c.Synchronized {
			s.printf("State   %s, %v off at %s\n", s.paint(green, "synchronized"), c.Offset.Round(time.Microsecond), c.LastSync.UTC().Format(time.TimeOnly))
		} else {
			s.printf("State   %s\n", s.paint(yellow, "not synchronized"))
		}
		if c.Problem != "" {
			s.printf("Problem %s\n", c.Problem)
		}
		if len(c.Sources) == 0 {
			return
		}
		s.printf("\n")
		s.table(func(row func(...any)) {
			row("  Server", "Address", optional(1, "Stratum"), "Offset", optional(2, "Delay"), "Problem")
			for _, x := range c.Sources {
				name := map[bool]string{true: "* ", false: "  "}[x.Selected] + x.Name
				if x.Error != "" {
					row(name, cmp.Or(x.Address, "-"), "-", "-", "-", s.paint(yellow, x.Error))
					continue
				}
				row(name, x.Address, x.Stratum, x.Offset.Round(time.Microsecond), x.Delay.Round(time.Microsecond), "-")
			}
		})
	})
}

func showGuest(s *Shell, ctx context.Context) error {
	g, err := client.Get[guest.Status](ctx, s.Client, "/v1/system/guest-agent", nil)
	if err != nil {
		return err
	}
	return s.show(g, func() {
		if g.Machine != "" {
			s.printf("Machine  %s%s\n", g.Machine, map[bool]string{true: ", virtual"}[g.Virtual])
		}
		state := s.paint(green, "ready")
		switch {
		case g.Problem != "":
			state = s.paint(yellow, g.Problem)
		case !g.Enabled:
			state = "disabled"
		case !g.Offered:
			state = "not in use, the host does not offer it"
		}
		s.printf("Agent    %s\n", state)
		if !g.Enabled {
			return
		}
		s.printf("\n")
		s.table(func(row func(...any)) {
			row("The host may", "")
			for _, p := range []struct {
				what    string
				allowed bool
			}{
				{"see host name and version", g.Allowed.Identity}, {"see interfaces and addresses", g.Allowed.Addresses},
				{"turn off and restart", g.Allowed.Shutdown}, {"stop writing to the disk for backups", g.Allowed.Freeze},
				{"run commands, read files, set passwords", false},
			} {
				row(p.what, map[bool]string{true: "yes", false: "no"}[p.allowed])
			}
		})
		if len(g.Requests) == 0 {
			return
		}
		s.printf("\n")
		s.table(func(row func(...any)) {
			row("Request", "Times", "Last", "")
			for _, r := range g.Requests {
				note := ""
				if r.Refused {
					note = s.paint(yellow, "refused")
				}
				row(r.Name, r.Count, duration(time.Since(r.Last))+" ago", note)
			}
		})
	})
}

func requestClock(s *Shell, ctx context.Context, args []string) error {
	if len(args) == 0 || len(args) > 2 {
		return errors.New("usage: request system clock set <yyyy-mm-dd hh:mm:ss>")
	}
	c, err := client.Post[clock.Status](ctx, s.Client, "/v1/system/clock", api.ClockRequest{Time: strings.Join(args, " ")})
	if err != nil {
		return err
	}
	s.printf("The clock is set to %s.\n", c.Now.UTC().Format("2006-01-02 15:04:05 MST"))
	if len(c.Sources) > 0 {
		s.printf("NTP servers are configured. As soon as they answer, their time counts.\n")
	}
	return nil
}

func showPackages(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]packages.Component](ctx, s.Client, "/v1/system/packages", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.table(func(row func(...any)) {
			row("Name", "Version", "From", "License")
			for _, x := range l {
				from := x.Kind
				if x.Patched {
					from += ", patched"
				}
				row(x.Name, x.Version, from, cmp.Or(x.License, "-"))
			}
		})
	})
}

// versions is what "show system version" displays.
type versions struct {
	Axion  string     `json:"axion"`
	BIRD   string     `json:"bird"`
	Kernel string     `json:"kernel"`
	Slot   string     `json:"slot,omitempty"`
	Built  *time.Time `json:"built,omitempty"`
	SHA256 string     `json:"sha256,omitempty"` // of the image that runs
}

func showVersion(s *Shell, ctx context.Context) error {
	info, err := client.Get[api.Info](ctx, s.Client, "/v1/system", nil)
	if err != nil {
		return err
	}
	parts, err := client.Get[[]packages.Component](ctx, s.Client, "/v1/system/packages", nil)
	if err != nil {
		return err
	}
	images, err := client.Get[[]image.Slot](ctx, s.Client, "/v1/system/software", nil)
	if err != nil {
		return err
	}
	v := versions{Axion: info.Version, Kernel: info.Kernel, Slot: info.Slot}
	for _, p := range parts {
		if p.Name == "bird" {
			v.BIRD = p.Version
		}
	}
	for _, i := range images {
		if i.Running && i.Manifest != nil {
			v.Built, v.SHA256 = &i.Manifest.Built, i.Manifest.FileSHA256
		}
	}
	return s.show(v, func() {
		built := ""
		if v.Built != nil {
			built = v.Built.Format(time.DateTime)
		}
		s.drawLogo()
		s.facts([][2]string{{"Axion", v.Axion}, {"BIRD", v.BIRD}, {"Kernel", v.Kernel}, {"Slot", v.Slot}, {"Built", built}, {"SHA-256", v.SHA256}})
	})
}

// memoryReport is what "show system memory" displays.
type memoryReport struct {
	Total      int64            `json:"total_bytes"`
	Available  int64            `json:"available_bytes"`
	Swapped    int64            `json:"swapped_bytes"`
	Services   []health.Service `json:"services"`
	Protection memguard.Status  `json:"protection"`
}

func showMemory(s *Shell, ctx context.Context) error {
	info, err := client.Get[api.Info](ctx, s.Client, "/v1/system", nil)
	if err != nil {
		return err
	}
	r := memoryReport{Total: info.MemoryTotal, Available: info.MemoryFree, Swapped: info.SwapTotal - info.SwapFree}
	if r.Services, err = client.Get[[]health.Service](ctx, s.Client, "/v1/services", nil); err != nil {
		return err
	}
	if r.Protection, err = client.Get[memguard.Status](ctx, s.Client, "/v1/system/memory", nil); err != nil {
		return err
	}
	return s.show(r, func() {
		p := r.Protection
		s.printf("Available   %d of %d MiB\nCompressed  %d MiB\nStalled     %.0f %% of the time for want of memory\n\n", r.Available>>20, r.Total>>20, r.Swapped>>20, p.Stalled)
		s.table(func(row func(...any)) {
			row("Process", "Resident", "Compressed", "Limit", "Used of it", "Ended")
			for _, x := range r.Services {
				if x.Part {
					continue // of a process that is listed
				}
				limit, used, ends := "-", "-", "-"
				if l := x.Limit; l != nil {
					limit, used, ends = fmt.Sprintf("%d MiB", l.Max>>20), fmt.Sprintf("%.0f%%", l.Percent()), fmt.Sprint(l.Ends)
				}
				row(x.Name, fmt.Sprintf("%d MiB", x.Memory>>20), fmt.Sprintf("%d MiB", x.Swapped>>20), limit, used, ends)
			}
		})
		s.printf("\n")
		switch {
		case !p.HeldUntil.IsZero():
			s.printf("%s until %s, then they are tried again.\n", s.paint(red, "BGP and RPKI are stopped"), p.HeldUntil.Local().Format(time.DateTime))
		case p.Inactive != "":
			s.printf("Protection is not active: %s\n", p.Inactive)
		default:
			s.printf("Protection is active.\n")
		}
		if p.Stops > 0 {
			s.printf("Last stop at %s, %d lately: %s\n", p.LastStop.Local().Format(time.DateTime), p.Stops, p.Reason)
		}
	})
}

func showUsers(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]auth.Login](ctx, s.Client, "/v1/users", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.table(func(row func(...any)) {
			row("  ID", "User", "Class", "Service", "From", optional(1, "Since"), "Idle")
			for _, x := range l {
				mark, since, idle := "  ", "-", "-"
				if x.Own {
					mark = "* "
				}
				if !x.Since.IsZero() {
					since, idle = x.Since.Local().Format(time.DateTime), duration(time.Since(x.LastUsed))
				}
				id := "-"
				if x.ID != 0 {
					id = fmt.Sprint(x.ID)
				}
				row(mark+id, x.User, x.Class, x.Service, cmp.Or(x.From, "-"), since, idle)
			}
		})
	})
}

func logoutSession(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: request system logout session <id>")
	}
	id, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil || id == 0 {
		return fmt.Errorf("%q is not the ID of a login", args[0])
	}
	return s.logoutOthers(ctx, api.LogoutRequest{ID: id})
}

func logoutUser(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: request system logout user <name>")
	}
	return s.logoutOthers(ctx, api.LogoutRequest{User: args[0]})
}

func (s *Shell) logoutOthers(ctx context.Context, r api.LogoutRequest) error {
	var out api.LogoutResult
	if err := s.Client.Do(ctx, http.MethodPost, "/v1/users/logout", nil, r, &out); err != nil {
		return err
	}
	s.printf("Logins ended: %d\n", out.Ended)
	return nil
}

// completeLogin completes the IDs of the logins of others, or the names of their users.
func completeLogin(names bool) func(*Shell, context.Context, []string) []config.Candidate {
	return func(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
		if len(args) > 0 {
			return nil
		}
		l, _ := client.Get[[]auth.Login](ctx, s.Client, "/v1/users", nil) // only a convenience
		for _, x := range l {
			c := config.Candidate{Word: fmt.Sprint(x.ID), Help: strings.TrimSpace(x.User + ", " + x.Service + " " + x.From)}
			if names {
				c = config.Candidate{Word: x.User, Help: x.Class}
			}
			if !x.Own && !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
		return out
	}
}

func showLockouts(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]auth.Source](ctx, s.Client, "/v1/system/lockouts", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		if len(l) == 0 {
			s.printf("No failed logins lately.\n")
			return
		}
		s.table(func(row func(...any)) {
			row("Source", "Failures", optional(2, "Service"), freeText(1, "Last user"), "Last", "Locked out until")
			for _, x := range l {
				until := "-"
				if !x.LockedUntil.IsZero() {
					until = s.paint(red, x.LockedUntil.Format(time.DateTime))
				}
				row(x.Source, x.Failures, x.Service, cmp.Or(x.User, "-"), x.Last.Format(time.DateTime), until)
			}
		})
	})
}

func clearLockout(s *Shell, ctx context.Context, args []string) error {
	var r api.ClearLockoutRequest
	switch len(args) {
	case 0:
	case 1:
		r.Source = args[0]
	default:
		return errors.New("usage: clear system lockout [<address>]")
	}
	if err := s.Client.Do(ctx, http.MethodPost, "/v1/system/lockouts/clear", nil, r, nil); err != nil {
		return err
	}
	s.printf("Cleared. See: show system lockout\n")
	return nil
}

func completeLockout(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) > 0 {
		return nil
	}
	l, _ := client.Get[[]auth.Source](ctx, s.Client, "/v1/system/lockouts", nil) // only a convenience
	for _, x := range l {
		out = append(out, config.Candidate{Word: x.Source, Help: fmt.Sprintf("%d failed logins", x.Failures)})
	}
	return out
}

func showCertificates(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]certs.Status](ctx, s.Client, "/v1/system/certificates", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.table(func(row func(...any)) {
			row("Certificate", optional(2, "Source"), "State", "Until", freeText(1, "Issuer"), "Names")
			for _, c := range l {
				state, until := s.paint(red, "missing"), "-"
				if !c.NotAfter.IsZero() {
					state, until = s.paint(red, "expired"), c.NotAfter.Format(time.DateOnly)
				}
				if c.Valid {
					state = s.paint(green, "valid")
				}
				row(c.Name, c.Source, state, until, cmp.Or(c.Issuer, "-"), cmp.Or(strings.Join(c.Domains, " "), "-"))
			}
		})
		for _, c := range l {
			if c.Error != "" {
				s.paragraph(fmt.Sprintf("%s: %s, next attempt at %s", c.Name, c.Error, c.NextAttempt.Format(time.DateTime)))
			}
		}
	})
}

func showAuthorities(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]outbound.AuthorityStatus](ctx, s.Client, "/v1/system/certificate-authorities", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.table(func(row func(...any)) {
			row("Authority", "State", "Until", "Trusted", "Subject")
			for _, a := range l {
				state, where := s.paint(green, "valid"), "everywhere"
				switch {
				case a.Valid:
				case time.Now().Before(a.NotBefore):
					state = s.paint(red, "not yet valid")
				default:
					state = s.paint(red, "expired")
				}
				if a.OnlyNamed {
					where = "where named"
				}
				row(a.Name, state, a.NotAfter.Format(time.DateOnly), where, a.Subject)
			}
		})
	})
}

func renewCertificate(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: request system certificate renew <name>")
	}
	if err := s.Client.Do(ctx, http.MethodPost, "/v1/system/certificates/"+url.PathEscape(args[0])+"/renew", nil, nil, nil); err != nil {
		return err
	}
	s.printf("Started. See: show system certificates\n")
	return nil
}

func completeCertificate(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) > 0 {
		return nil
	}
	l, _ := client.Get[[]certs.Status](ctx, s.Client, "/v1/system/certificates", nil) // only a convenience
	for _, c := range l {
		out = append(out, config.Candidate{Word: c.Name, Help: strings.Join(c.Domains, " ")})
	}
	return out
}

func showDisks(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]api.Disk](ctx, s.Client, "/v1/system/disks", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.table(func(row func(...any)) {
			row("Disk", "Size", "Model")
			for _, d := range l {
				row(d.Name, fmt.Sprintf("%d MiB", d.Size>>20), d.Model)
			}
		})
	})
}

func showSoftware(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]image.Slot](ctx, s.Client, "/v1/system/software", nil)
	if err != nil {
		return err
	}
	if len(l) == 0 && !s.json {
		s.printf("No system image is installed on this machine.\n")
		return nil
	}
	return s.show(l, func() {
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
		s.printf("\nSHA-256 of the images:\n")
		for _, x := range l {
			if x.Manifest != nil {
				s.printf("%s  %s\n", x.Name, x.Manifest.FileSHA256)
			}
		}
	})
}

func showWireGuard(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]netif.TunnelStatus](ctx, s.Client, "/v1/wireguard", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		for _, t := range l {
			s.printf("%s: port %d, public key %s\n", t.Name, t.ListenPort, t.PublicKey)
			if t.Instance != "" {
				s.printf("  Routing instance: %s\n", t.Instance)
			}
			for _, a := range t.Sources {
				s.printf("  Source: %s%s\n", a.Address, map[bool]string{true: ", no interface has this address"}[a.Missing])
			}
			for _, p := range t.Peers {
				seen := "never"
				if !p.LastHandshake.IsZero() {
					seen = p.LastHandshake.Format(time.DateTime)
				}
				var allowed []string
				for _, a := range p.AllowedIPs {
					allowed = append(allowed, fmt.Sprint(a))
				}
				s.printf("  peer %s\n", p.PublicKey)
				s.facts([][2]string{{"  Endpoint", fmt.Sprint(p.Endpoint)}, {"  Last handshake", seen}, {"  Received", amount(uint64(p.RxBytes))}, {"  Sent", amount(uint64(p.TxBytes))}, {"  Allowed IPs", strings.Join(allowed, " ")}})
			}
		}
	})
}

func requestToken(s *Shell, ctx context.Context) error {
	t, err := client.Post[api.APIToken](ctx, s.Client, "/v1/system/api-token", nil)
	if err != nil {
		return err
	}
	return s.show(t, func() {
		s.printf("Token (shown only now): %s\nTo enable it:\n  set system services api token <name> class <class>\n  set system services api token <name> hash %s\n", t.Token, t.Hash)
	})
}

func requestKeyPair(s *Shell, ctx context.Context) error {
	k, err := client.Post[api.KeyPair](ctx, s.Client, "/v1/wireguard/keypair", nil)
	if err != nil {
		return err
	}
	return s.show(k, func() {
		s.printf("Private key: %s\nPublic key:  %s\n", k.PrivateKey, k.PublicKey)
	})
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
	s.printf("SHA-256 of the image: %s\n", m.FileSHA256)
	s.printf("Version %s is installed on %s with the active configuration.\nRemove the ISO and reboot.\n", m.Version, args[0])
	return nil
}

var softwareOptions = options{{name: "sha256", value: "<checksum>", help: "Expected checksum of the file; required for http"},
	{name: "stage", help: "Only install the image, do not boot it at the next start"}}

func requestUpgrade(s *Shell, ctx context.Context, args []string) error {
	o, name, err := softwareOptions.parse(args, 1)
	if err != nil {
		return err
	}
	if len(name) != 1 {
		return errors.New("usage: request system software add <url|file|-> [sha256 <checksum>] [stage]")
	}
	how := api.UpgradeOptions{SHA256: o["sha256"], Stage: o["stage"] != ""}
	var m image.Manifest
	if u, perr := url.Parse(name[0]); perr == nil && (u.Scheme == "https" || u.Scheme == "http") {
		s.printf("Downloading...\n")
		m, err = client.Post[image.Manifest](ctx, s.Client, "/v1/system/software/fetch", api.FetchRequest{URL: name[0], UpgradeOptions: how})
	} else {
		m, err = s.upload(ctx, name[0], how)
	}
	if err != nil {
		return err
	}
	s.printf("SHA-256 of the image: %s\nIts signature is valid. Compare the checksum with the one that was published.\n", m.FileSHA256)
	if how.Stage {
		s.printf("Version %s is installed, but not used before \"request system software boot\" selects it.\n", m.Version)
		return nil
	}
	s.printf("Version %s is ready. It will be tried at the next reboot and kept if it works.\n", m.Version)
	return nil
}

func (s *Shell) upload(ctx context.Context, name string, o api.UpgradeOptions) (m image.Manifest, err error) {
	r := io.NopCloser(s.In)
	switch {
	case name != "-":
		if s.Open == nil {
			return m, errors.New("remote sessions cannot use files of the router; give a https URL, or pipe the image: ssh <router> request system software add - < axion.img")
		}
		if r, err = s.Open(name); err != nil {
			return m, err
		}
	case s.In == nil:
		return m, errors.New("- is for commands without terminal: ssh <router> request system software add - < axion.img")
	}
	defer func() { _ = r.Close() }()
	return m, s.Client.Upgrade(ctx, r, o, &m)
}

func requestSoftwareRollback(s *Shell, ctx context.Context) error {
	m, err := client.Post[image.Manifest](ctx, s.Client, "/v1/system/software/rollback", nil)
	if err != nil {
		return err
	}
	s.printf("SHA-256 of the image: %s\n", m.FileSHA256)
	s.printf("Version %s will be used after the next reboot.\n", m.Version)
	return nil
}

func requestBoot(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: request system software boot <a|b>")
	}
	m, err := client.Post[image.Manifest](ctx, s.Client, "/v1/system/software/boot", api.BootRequest{Slot: args[0]})
	if err != nil {
		return err
	}
	s.printf("The next start uses slot %s with version %s.\n", args[0], m.Version)
	return nil
}

// OpenFile opens a file for a user of the console.
func OpenFile(name string) (io.ReadCloser, error) { return os.Open(name) }
