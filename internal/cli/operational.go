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
	"github.com/routedbits/axion/internal/vrf"
)

var operationalCommands []*command

func init() { // breaks the initialization cycle between commands and Shell
	operationalCommands = []*command{
		{name: "show", help: "Show the state of the router", sub: []*command{
			{name: "bgp", help: "Show BGP sessions", run: showBGP, data: true, options: bgpOptions, complete: bgpOptions.completer(nil), sub: []*command{
				{name: "summary", help: "Show all sessions and totals", run: showBGPSummary, data: true, options: bgpOptions, complete: bgpOptions.completer(nil)},
				{name: "neighbor", help: "Show the details of one or all neighbors", run: showNeighbor, data: true, options: neighborOptions, complete: completeShowNeighbor},
			}},
			{name: "configuration", help: "Show the active configuration", run: showConfiguration,
				complete: func(s *Shell, ctx context.Context, args []string) []config.Candidate {
					return s.completePath(ctx, nil, args)
				}},
			{name: "bmp", help: "Show connections to BMP collectors", run: noArgs(showBMP), data: true, sub: []*command{
				{name: "station", help: "Show the details of one or all collectors", run: showStation, data: true, complete: completeStation},
			}},
			{name: "rpki", help: "Show connections to RPKI servers", run: noArgs(showRPKI), data: true, sub: []*command{
				{name: "prefixes", help: "Show RPKI entries, for all prefixes or those that cover an address or prefix", run: showOrigins, data: true, options: originOptions, complete: originOptions.completer(completeOrigin)},
				{name: "server", help: "Show the details of one or all RPKI servers", run: showCache, data: true, complete: completeCache},
			}},
			{name: "dhcp", help: "Show DHCP client leases", run: noArgs(showDHCP), data: true, sub: []*command{
				{name: "relay", help: "Show the DHCP relay and its counters", run: noArgs(showDHCPRelay), data: true},
			}},
			{name: "dns", help: "Show DNS servers and their zones", run: noArgs(showDNS), data: true, sub: []*command{
				{name: "contents", help: "Show the contents of a zone as they were loaded", run: showZone, ready: atLeast(2), data: true, options: versionOptions, complete: completeVersion},
				{name: "history", help: "Show the stored versions of a zone", run: showZoneHistory, ready: atLeast(2), data: true, complete: completeZone(false)},
				{name: "zone", help: "Show the details of a zone: state, last error, local changes", run: showZoneDetails, ready: atLeast(2), data: true, complete: completeZone(false)},
				{name: "keys", help: "Show DNSSEC keys, and the DS records for the parent zones", run: noArgs(showDNSKeys), data: true},
			}},
			{name: "firewall", help: "Show firewall filters with packets and bytes per term", run: noArgs(func(s *Shell, ctx context.Context) error { return showFirewall(s, ctx, scope{}) }), data: true,
				sub: append(scoped(true, showFirewall), &command{name: "rules", help: "Show the nftables rules in the kernel", run: noArgs(showText("/v1/firewall/rules"))})},
			{name: "instances", help: "Show routing instances (VRF)", run: noArgs(showInstances), data: true},
			{name: "interfaces", help: "Show interfaces and their state", run: showInterfaces, data: true, complete: completeInterface, sub: []*command{
				{name: "addresses", help: "Show the addresses of all interfaces", run: noArgs(showAddresses), data: true},
				{name: offload, help: offloadHelp, run: noArgs(func(s *Shell, ctx context.Context) error { return showOffload(s, ctx, "") }), data: true},
				{name: "router-advertisement", help: "Show interfaces with router advertisements", run: noArgs(showAdvertisements), data: true},
				{name: pluggables, help: "Show pluggable modules: state, type, light levels, temperature", run: noArgs(func(s *Shell, ctx context.Context) error { return showPluggables(s, ctx, "") }), data: true},
			}},
			{name: "maintenance", help: "Show active maintenance and the remaining traffic", run: noArgs(showMaintenance), data: true},
			{name: "lldp", help: "Show LLDP information", sub: []*command{
				{name: "neighbors", help: "Show LLDP neighbors", run: noArgs(showLLDP(false)), data: true, sub: []*command{
					{name: "detail", help: "Show LLDP neighbors with descriptions and addresses", run: noArgs(showLLDP(true)), data: true},
				}},
			}},
			{name: "log", help: "Show log messages", run: showLog, data: true, options: logOptions, complete: logOptions.completer(nil)},
			{name: "mac-addresses", help: "Show the MAC address table of bridges and VXLAN", run: showMACs, data: true, complete: completeInterface},
			{name: "metrics", help: "Show all metrics in the Prometheus format", run: noArgs(showText("/v1/metrics"))},
			{name: "nat", help: "Show NAT rules and their connections", run: noArgs(showNAT), data: true, sub: []*command{
				{name: "translations", help: "Show active translations, for all addresses or an address or prefix", run: showTranslations, data: true, complete: hint("<address|prefix>", "Address before or after translation")},
			}},
			{name: "nat64", help: "Show the NAT64 configuration, clients in use, and dropped packets", run: noArgs(showNAT64), data: true, sub: []*command{
				{name: "clients", help: "Show NAT64 clients and their addresses in IPv4 filters", run: noArgs(showNAT64Clients), data: true},
			}},
			{name: "neighbors", help: "Show the neighbor table (ARP, ND)", run: noArgs(showNeighbors), data: true},
			{name: "route", help: "Show the routing table", run: showRoute("", "", routeOptions), data: true, options: routeOptions, complete: routeOptions.completer(completeRoute), sub: []*command{
				{name: "advertised", help: "Show routes advertised to a neighbor", run: showRoute(bird.Advertised, "", routeOptions), ready: func(args []string) bool { return routeOptions.has(args, "neighbor") }, data: true, options: routeOptions, complete: routeOptions.completer(completeRoute)},
				{name: "bgp", help: "Show BGP routes, by AS path, community, or RPKI state", run: showRoute("", bird.BGP, bgpRouteOptions), data: true, options: bgpRouteOptions, complete: bgpRouteOptions.completer(completeRoute)},
				{name: "checks", help: "Show gateway checks of static routes", run: noArgs(showGateways), data: true},
				{name: "filtered", help: "Show routes rejected by the import policy, requires keep-received", run: showRoute(bird.Filtered, "", routeOptions), data: true, options: routeOptions, complete: routeOptions.completer(completeRoute)},
				{name: "received", help: "Show routes as received, before the import policy, requires keep-received", run: showRoute(bird.Received, "", routeOptions), ready: func(args []string) bool { return routeOptions.has(args, "neighbor") }, data: true, options: routeOptions, complete: routeOptions.completer(completeRoute)},
				{name: "summary", help: "Show the size of the routing tables", run: noArgs(showRouteSummary), data: true},
			}},
			{name: "speed-test", help: "Show the throughput test server and the last tests", run: noArgs(showSpeedTest), data: true},
			{name: "sflow", help: "Show sFlow samples and collectors", run: noArgs(showSFlow), data: true},
			{name: "system", help: "Show system information", run: noArgs(showSystem), data: true, sub: []*command{
				showCertificates(),
				showAuthorities(),
				showBackup(),
				showDynamicDNS(),
				{name: "commit", help: "Show the commit history, or the changes of one commit", run: showCommits, data: true, complete: completeCommits},
				{name: "configuration-lock", help: "Show who has locked the configuration", run: noArgs(showLock), data: true},
				{name: "lockout", help: "Show failed logins and blocked addresses", run: noArgs(showLockouts), data: true},
				{name: "rollback", help: "Compare with an earlier configuration, or compare two", run: showRollback, data: true, complete: completeRollback},
				{name: "clock", help: "Show the time and the NTP servers", run: noArgs(showClock), data: true},
				{name: "guest-agent", help: "Show the permissions and requests of the hypervisor", run: noArgs(showGuest), data: true},
				{name: "cpu", help: "Show CPU usage per processor, now and over the last minutes", run: noArgs(showCPU), data: true},
				{name: "processes", help: "Show all processes, sorted by CPU usage", run: noArgs(showProcesses), data: true},
				{name: "memory", help: "Show memory usage and memory protection", run: noArgs(showMemory), data: true},
				{name: "packages", help: "Show software in the image, with versions and licenses", run: noArgs(showPackages), data: true},
				{name: "services", help: "Show services and their health, or the details of one", run: showServices, data: true, complete: completeService},
				{name: "hardware", help: "Show hardware: model, firmware, processor, network cards; serial numbers require class operator", run: noArgs(showHardware), data: true},
				{name: "disks", help: "Show disks for the installation", run: noArgs(showDisks), data: true},
				{name: "version", help: "Show the versions of axion, BIRD, and the kernel", run: noArgs(showVersion), data: true},
				showSoftware(),
			}},
			{name: "users", help: "Show logged-in users", run: noArgs(showUsers), data: true},
			{name: "vrrp", help: "Show VRRP groups and the active routers", run: noArgs(showVRRP(false)), data: true, sub: []*command{
				{name: "detail", help: "Show VRRP groups with priorities and the reason for the last change", run: noArgs(showVRRP(true)), data: true},
			}},
			showWireGuard(),
		}},
		{name: "monitor", help: "Monitor the router in real time", run: noArgs(monitorAll), sub: []*command{
			{name: "bgp", help: "Monitor BGP sessions and update rates", run: noArgs(monitorBGP)},
			{name: "firewall", help: "Monitor the packet rates of filter terms", run: noArgs(func(s *Shell, ctx context.Context) error { return monitorFirewall(s, ctx, scope{}) }), sub: scoped(false, monitorFirewall)},
			{name: "interfaces", help: "Monitor the bandwidth of interfaces", run: monitorInterfaces, complete: completeCard},
			{name: "log", help: "Show log messages as they arrive", run: monitorLog, data: true, options: logOptions, complete: logOptions.completer(nil)},
			{name: "traffic", help: "Capture packets on an interface", run: monitorTraffic, ready: atLeast(1), options: trafficOptions, complete: trafficOptions.after(completeCard)},
		}},
		{name: "ping", help: "Send echo requests to a host", run: ping, ready: atLeast(1), data: true, options: pingOptions, complete: pingOptions.after(hint("<host>", "Host name or address"))},
		{name: "traceroute", help: "Show the path to a host", run: traceroute, ready: atLeast(1), data: true, options: traceOptions, complete: traceOptions.after(hint("<host>", "Host name or address"))},
		{name: "mtr", help: "Monitor the path to a host, with loss and delay per hop", run: mtr, ready: atLeast(1), data: true, options: mtrOptions, complete: mtrOptions.after(hint("<host>", "Host name or address"))},
		{name: "clear", help: "Clear state or reset connections", sub: []*command{
			{name: "bgp", help: "Restart BGP sessions", sub: []*command{
				{name: "neighbor", help: "Restart a BGP session", run: clearBGP, ready: atLeast(1), options: clearOptions, complete: clearOptions.after(completeNeighbor)},
			}},
			{name: "bmp", help: "Reset connections to BMP collectors", sub: []*command{
				{name: "station", help: "Reconnect to a BMP collector and send all routes again", run: clearStation, ready: atLeast(1), complete: completeStation},
			}},
			{name: "neighbors", help: "Delete an entry of the neighbor table (ARP, ND), or all of an interface", run: clearNeighbors, ready: atLeast(1), options: hostOptions, complete: hostOptions.completer(completeHost)},
			{name: "rpki", help: "Reset connections to RPKI servers", sub: []*command{
				{name: "server", help: "Reconnect to an RPKI server and load its data again", run: clearCache, ready: atLeast(1), complete: completeCache},
			}},
			{name: "system", help: "Clear system state", sub: []*command{
				{name: "configuration-lock", help: "Release the configuration lock of any user", run: noArgs(clearLock)},
				{name: "lockout", help: "Unblock an address after failed logins, or all addresses", run: clearLockout, complete: completeLockout},
			}},
		}},
		{name: "configure", help: "Enter configuration mode", run: noArgs(runConfigure), sub: []*command{
			{name: "exclusive", help: "Enter configuration mode and lock the configuration", run: noArgs(runExclusive)},
		}},
		{name: "request", help: "Perform an action", sub: []*command{
			{name: "api-token", help: "Generate an API token", run: noArgs(requestToken), data: true},
			{name: "dns", help: "Manage the contents of DNS zones", sub: []*command{
				{name: "load", help: "Replace the contents of a zone from the terminal", run: loadZone, ready: atLeast(2), complete: completeZone(false)},
				{name: "rollback", help: "Restore an earlier version of a zone (default: the previous one)", run: rollbackZone, ready: atLeast(2), complete: completeZone(false)},
				{name: "record", help: "Change single records, until the whole zone is loaded again", sub: []*command{
					{name: "set", help: "Replace all records with this name and type", run: changeRecords(dns.SetRecords), ready: atLeast(5), complete: completeRecord},
					{name: "add", help: "Add a record, and keep others with this name and type", run: changeRecords(dns.AddRecords), ready: atLeast(5), complete: completeRecord},
					{name: "delete", help: "Delete all records with this name and type", run: changeRecords(dns.DeleteRecords), ready: atLeast(4), complete: completeRecord},
				}},
				{name: "delete", help: "Delete the contents of a zone that is not configured", run: deleteZone, ready: atLeast(2), complete: completeZone(true)},
			}},
			{name: "maintenance", help: "Control maintenance mode of the router, a BGP neighbor, or an interface", sub: []*command{
				{name: "start", help: "Move traffic away without closing sessions; run again to change the text or time limit", run: maintain("start", startOptions), options: startOptions, complete: startOptions.completer(nil)},
				{name: "close-sessions", help: "Close the BGP sessions that are in maintenance mode", run: maintain("close-sessions", maintenanceOptions), options: maintenanceOptions, complete: maintenanceOptions.completer(nil)},
				{name: "stop", help: "End maintenance mode and return to service", run: maintain("stop", maintenanceOptions), options: maintenanceOptions, complete: maintenanceOptions.completer(nil)},
			}},
			{name: "speed-test", help: "Measure the throughput to an iperf3 server", run: speedTest, ready: atLeast(1), data: true, options: speedOptions, complete: speedOptions.after(hint("<host>", "Host name or address"))},
			{name: "system", help: "Perform a system action", sub: []*command{
				{name: "backup", help: "Manage git backups of the configuration", sub: []*command{
					{name: "push", help: "Push the configuration to a git repository now", run: pushBackup, ready: atLeast(1), complete: completeBackup},
				}},
				{name: "dynamic-dns", help: "Manage dynamic DNS names", sub: []*command{
					{name: "update", help: "Update a dynamic DNS name now", run: updateDynamicDNS, ready: atLeast(1), complete: completeDynamicDNS},
				}},
				{name: "certificate", help: "Manage certificates", sub: []*command{
					{name: "renew", help: "Renew an ACME certificate now", run: renewCertificate, ready: atLeast(1), complete: completeCertificate},
				}},
				{name: "install", help: "Install the system to a disk", run: requestInstall, ready: atLeast(1), complete: completeDisk},
				{name: "logout", help: "End sessions of other users", sub: []*command{
					{name: "session", help: "End one session, by its ID in: show users", run: logoutSession, ready: atLeast(1), complete: completeLogin(false)},
					{name: "user", help: "End all sessions of a user, except your own", run: logoutUser, ready: atLeast(1), complete: completeLogin(true)},
				}},
				{name: "poweroff", help: "Shut down the router", run: noArgs(func(s *Shell, ctx context.Context) error {
					return s.confirmed(ctx, "Power off the system?", "/v1/system/poweroff")
				})},
				{name: "reboot", help: "Restart the router", run: requestReboot, options: rebootOptions, complete: rebootOptions.completer(nil)},
				{name: "resume-bgp", help: "Start BGP and RPKI after they were stopped by memory protection", run: noArgs(func(s *Shell, ctx context.Context) error {
					return s.Client.Do(ctx, http.MethodPost, "/v1/system/memory/resume", nil, nil, nil)
				})},
				{name: "clock", help: "Manage the clock", sub: []*command{
					{name: "set", help: "Set the date and time", run: requestClock, ready: atLeast(1), complete: hint("<yyyy-mm-dd hh:mm:ss>", "Time in UTC, or with an offset, such as 2026-12-30T14:05:00+01:00")},
				}},
				{name: "service", help: "Manage services", sub: []*command{
					{name: "restart", help: "Restart a service", run: restartService, ready: atLeast(1), complete: completeService},
				}},
				{name: "software", help: "Manage system images", sub: []*command{
					{name: "add", help: "Install a system image into the inactive slot", run: requestUpgrade, ready: atLeast(1),
						options: softwareOptions, complete: softwareOptions.after(hint("<url|file|->", "URL of the signed system image, or - for the standard input"))},
					{name: "select", help: "Select the slot for the next start", run: requestSelect, ready: atLeast(1), complete: hint("<a|b>", "Slot to start from, kept only if it starts correctly; the running slot cancels a pending change")},
					{name: "rollback", help: "Select the other slot for the next start", run: noArgs(requestSoftwareRollback)},
				}},
			}},
			{name: "wireguard", help: "Manage WireGuard keys", sub: []*command{
				{name: "generate-keypair", help: "Generate a WireGuard key pair", run: noArgs(requestKeyPair), data: true},
			}},
		}},
		{name: "help", help: "Show the manual", run: help, complete: completeHelp},
		{name: "man", help: "Show the manual, same as help", run: help, complete: completeHelp},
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
		var facts [][2]string
		row := func(name, text string) { facts = append(facts, [2]string{name, text}) }
		row("Host name:", strings.TrimSuffix(i.Hostname+"."+i.Domain, "."))
		if m := i.Machine.String(); m != "" {
			row("Machine:", m)
		}
		row("Version:", i.Version)
		row("Kernel:", i.Kernel)
		row("Running from:", from)
		row("Uptime:", duration(time.Duration(i.Uptime)*time.Second))
		row("CPU:", fmt.Sprintf("%d, %.0f%% busy, load %.2f", i.CPUs, i.CPUPercent, i.Load))
		row("Memory:", fmt.Sprintf("%d MiB, %d MiB available", i.MemoryTotal>>20, i.MemoryFree>>20))
		if i.SwapTotal > 0 {
			row("Compressed swap:", fmt.Sprintf("%d MiB, %d MiB used", i.SwapTotal>>20, (i.SwapTotal-i.SwapFree)>>20))
		}
		row("TLS fingerprint:", i.TLSFingerprint)
		row("SSH host key:", i.SSHFingerprint)
		if i.Unused != nil {
			row("Configuration:", unusedCommit(i.Unused))
		}
		if f := i.Failed; f != nil {
			row("Version not kept:", fmt.Sprintf("%s in slot %s, started %s: %s", f.Version, f.Slot, utc(f.Time), f.Reason))
		}
		if !i.CommitDeadline.IsZero() {
			row("Unconfirmed commit:", "will be rolled back at "+utc(i.CommitDeadline))
		}
		s.pairs(facts)
	})
}

func showGateways(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]gateway.Status](ctx, s.Client, "/v1/routes/checks", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.sorted([]field{{name: "Address"}, {name: "Interface"}, instance, {name: "State"}, lasting, {name: "Last answer", right: true, rank: 5}, {name: "Lost", right: true, rank: 4}, {name: "Sent", right: true, rank: 4}}, each(l, func(g gateway.Status) []string {
			state, rtt := s.paint(green, "answers"), none
			if !g.Up {
				state = s.paint(red, "no answer")
			}
			if g.RTT > 0 {
				rtt = fmt.Sprintf("%.2f ms", g.RTT)
			}
			return []string{g.Address.String(), cmp.Or(g.Interface, none), cmp.Or(g.Instance, vrf.Default), state, since(g.Since), rtt, count(g.Lost), count(g.Sent)}
		}))
	})
}

func showClock(s *Shell, ctx context.Context) error {
	c, err := client.Get[clock.Status](ctx, s.Client, "/v1/system/clock", nil)
	if err != nil {
		return err
	}
	return s.show(c, func() {
		state, offset, measured := s.paint(yellow, "not synchronized"), "", ""
		if c.Synchronized {
			state, offset, measured = s.paint(green, "synchronized"), c.Offset.Round(time.Microsecond).String(), utc(c.LastSync)
		}
		s.summary([][2]string{{"Time", utc(c.Now)}, {"State", state}, {"Offset", offset}, {"Measured", measured}, {"Problem", c.Problem}})
		if len(c.Sources) == 0 {
			return
		}
		s.printf("\n")
		s.sorted([]field{{name: "Server"}, {name: "State"}, {name: "Address", rank: 1}, {name: "Offset", right: true, rank: 4}, {name: "Delay", right: true, rank: 5}, {name: "Stratum", right: true, rank: 6}, {name: "Problem", usual: none}}, each(c.Sources, func(x clock.Source) []string {
			if x.Error != "" {
				return []string{x.Name, s.paint(yellow, "failed"), cmp.Or(x.Address, none), none, none, none, x.Error}
			}
			state := "answers"
			if x.Selected {
				state = s.paint(green, "selected")
			}
			return []string{x.Name, state, x.Address, x.Offset.Round(time.Microsecond).String(), x.Delay.Round(time.Microsecond).String(), strconv.Itoa(x.Stratum), none}
		}))
	})
}

func showGuest(s *Shell, ctx context.Context) error {
	g, err := client.Get[guest.Status](ctx, s.Client, "/v1/system/guest-agent", nil)
	if err != nil {
		return err
	}
	return s.show(g, func() {
		machine := g.Machine
		if machine != "" && g.Virtual {
			machine += ", virtual"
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
		s.summary([][2]string{{"Machine", machine}, {"State", state}})
		if !g.Enabled {
			return
		}
		s.printf("\n")
		var allowed [][]string
		for _, p := range []struct {
			what    string
			allowed bool
		}{
			{"see host name and version", g.Allowed.Identity}, {"see interfaces and addresses", g.Allowed.Addresses},
			{"turn off and restart", g.Allowed.Shutdown}, {"stop writing to the disk for backups", g.Allowed.Freeze},
			{"run commands, read files, set passwords", false},
		} {
			allowed = append(allowed, []string{p.what, map[bool]string{true: "yes", false: "no"}[p.allowed]})
		}
		s.list([]field{{name: "The host may"}, {name: "Allowed"}}, allowed)
		if len(g.Requests) == 0 {
			return
		}
		s.printf("\n")
		s.sorted([]field{{name: "Request"}, {name: "State"}, {name: "Times", right: true}, {name: "Last", right: true}}, each(g.Requests, func(r guest.Request) []string {
			state := "answered"
			if r.Refused {
				state = s.paint(yellow, "refused")
			}
			return []string{r.Name, state, count(r.Count), ago(r.Last)}
		}))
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
		s.sorted([]field{{name: "Name"}, {name: "Version"}, {name: "From"}, {name: "License", rank: 1, shorten: cutEnd}}, each(l, func(x packages.Component) []string {
			from := x.Kind
			if x.Patched {
				from += ", patched"
			}
			return []string{x.Name, x.Version, from, cmp.Or(x.License, none)}
		}))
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
			built = utc(*v.Built)
		}
		s.drawLogo()
		s.summary([][2]string{{"Axion", v.Axion}, {"BIRD", v.BIRD}, {"Kernel", v.Kernel}, {"Slot", v.Slot}, {"Built", built}, {"SHA-256", v.SHA256}})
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
		protection, stop := "active", ""
		switch {
		case !p.HeldUntil.IsZero():
			protection = s.paint(red, "BGP and RPKI are stopped") + " until " + utc(p.HeldUntil)
		case p.Inactive != "":
			protection = "not active, " + p.Inactive
		}
		if p.Stops > 0 {
			stop = fmt.Sprintf("%s, %d lately: %s", utc(p.LastStop), p.Stops, p.Reason)
		}
		s.summary([][2]string{{"Available", fmt.Sprintf("%d of %d MiB", r.Available>>20, r.Total>>20)}, {"Compressed", fmt.Sprintf("%d MiB", r.Swapped>>20)},
			{"Stalled", fmt.Sprintf("%.0f%% of the time by insufficient memory", p.Stalled)}, {"Protection", protection}, {"Last stop", stop}})
		s.printf("\n")
		var rows [][]string
		for _, x := range r.Services {
			if x.Part {
				continue // of a process that is listed
			}
			limit, used, ends := none, none, none
			if l := x.Limit; l != nil {
				limit, used, ends = fmt.Sprintf("%d MiB", l.Max>>20), fmt.Sprintf("%.0f%%", l.Percent()), count(uint64(l.Ends))
			}
			rows = append(rows, []string{x.Name, fmt.Sprintf("%d MiB", x.Memory>>20), fmt.Sprintf("%d MiB", x.Swapped>>20), limit, used, ends})
		}
		s.sorted([]field{{name: "Process"}, {name: "Resident", right: true}, {name: "Compressed", right: true}, {name: "Limit", right: true}, {name: "Used of it", right: true}, {name: "Ended", right: true}}, rows)
	})
}

func showUsers(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]auth.Login](ctx, s.Client, "/v1/users", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.list([]field{{name: "  ID"}, {name: "User"}, {name: "Class", rank: 4}, {name: "Service"}, {name: "From"}, {name: "Idle", right: true, rank: 1}, {name: "Since", rank: 5}}, each(l, func(x auth.Login) []string {
			id, idle := "  ", none
			if x.Own {
				id = "* "
			}
			if x.ID != 0 {
				id += strconv.FormatUint(x.ID, 10)
			} else {
				id += none
			}
			if known(x.Since) {
				idle = since(x.LastUsed)
			}
			return []string{id, x.User, x.Class, x.Service, cmp.Or(x.From, none), idle, cmp.Or(utc(x.Since), none)}
		}))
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
		s.sorted([]field{{name: "Source"}, {name: "Locked out until"}, {name: "Failures", right: true, rank: 4}, {name: "Last user", rank: 1, shorten: cutEnd, least: map[int]int{3: 20}}, {name: "Service", rank: 5}, {name: "Last", rank: 2}}, each(l, func(x auth.Source) []string {
			return []string{x.Source, cmp.Or(s.paint(red, utc(x.LockedUntil)), none), count(uint64(x.Failures)), cmp.Or(x.User, none), cmp.Or(x.Service, none), utc(x.Last)}
		}))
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
	s.printf("Cleared.\n")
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

func showCertificates() *command {
	state := func(s *Shell, c certs.Status) string {
		switch {
		case c.Valid && c.Error != "":
			return s.paint(yellow, "valid, renewal failed")
		case c.Valid:
			return s.paint(green, "valid")
		case c.NotAfter.IsZero():
			return s.paint(red, "missing")
		}
		return s.paint(red, "expired")
	}
	return entries(command{name: "certificates", help: "Show TLS certificates, or the details of one"}, "/v1/system/certificates", func(c certs.Status) string { return c.Name },
		func(s *Shell, l []certs.Status) {
			s.sorted([]field{{name: "Certificate"}, {name: "State"}, {name: "Until", rank: 2}, {name: "Source", rank: 5}, {name: "Issuer", rank: 4}, {name: "Names", rank: 1, shorten: cutWords}}, each(l, func(c certs.Status) []string {
				until := none
				if !c.NotAfter.IsZero() {
					until = c.NotAfter.UTC().Format(time.DateOnly)
				}
				return []string{c.Name, state(s, c), until, cmp.Or(c.Source, none), cmp.Or(c.Issuer, none), cmp.Or(strings.Join(c.Domains, " "), none)}
			}))
		}, func(s *Shell, c certs.Status) {
			s.facts([][2]string{{"State", state(s, c)}, {"Until", utc(c.NotAfter)}, {"Source", c.Source}, {"Issuer", c.Issuer}, {"Names", strings.Join(c.Domains, " ")}, {"SHA-256", c.Fingerprint},
				{"Next attempt", utc(c.NextAttempt)}, {"Last error", c.Error}})
		})
}

func showAuthorities() *command {
	state := func(s *Shell, a outbound.AuthorityStatus) string {
		switch {
		case a.Valid:
			return s.paint(green, "valid")
		case time.Now().Before(a.NotBefore):
			return s.paint(red, "not yet valid")
		}
		return s.paint(red, "expired")
	}
	where := func(a outbound.AuthorityStatus) string {
		return map[bool]string{true: "where named", false: "everywhere"}[a.OnlyNamed]
	}
	return entries(command{name: "certificate-authorities", help: "Show private CAs and their expiration"}, "/v1/system/certificate-authorities", func(a outbound.AuthorityStatus) string { return a.Name },
		func(s *Shell, l []outbound.AuthorityStatus) {
			s.sorted([]field{{name: "Authority"}, {name: "State"}, {name: "Until", rank: 2}, {name: "Trusted", rank: 4}, {name: "Subject", rank: 1, shorten: cutEnd}}, each(l, func(a outbound.AuthorityStatus) []string {
				return []string{a.Name, state(s, a), a.NotAfter.UTC().Format(time.DateOnly), where(a), cmp.Or(a.Subject, none)}
			}))
		}, func(s *Shell, a outbound.AuthorityStatus) {
			s.facts([][2]string{{"State", state(s, a)}, {"From", utc(a.NotBefore)}, {"Until", utc(a.NotAfter)}, {"Trusted", where(a)}, {"Subject", a.Subject}, {"SHA-256", a.Fingerprint}})
		})
}

func renewCertificate(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: request system certificate renew <name>")
	}
	if err := s.Client.Do(ctx, http.MethodPost, "/v1/system/certificates/"+url.PathEscape(args[0])+"/renew", nil, nil, nil); err != nil {
		return err
	}
	s.printf("Started.\n")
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
		s.sorted([]field{{name: "Disk"}, {name: "Size", right: true}, {name: "Model"}}, each(l, func(d api.Disk) []string {
			return []string{d.Name, fmt.Sprintf("%d MiB", d.Size>>20), cmp.Or(d.Model, none)}
		}))
	})
}

func showSoftware() *command {
	state := func(x image.Slot) string {
		var l []string
		for _, f := range []struct {
			on   bool
			name string
		}{{x.Running, "running"}, {x.Default, "default"}, {x.Next, "next boot"}, {x.Error != "", "not usable"}, {x.Failed != "", "not kept"}} {
			if f.on {
				l = append(l, f.name)
			}
		}
		return strings.Join(l, ", ")
	}
	return entries(command{name: "software", help: "Show the image slots, or the details of one"}, "/v1/system/software", func(x image.Slot) string { return x.Name },
		func(s *Shell, l []image.Slot) {
			s.sorted([]field{{name: "Slot"}, {name: "State"}, {name: "Version"}, {name: "Built", rank: 4}, checksum}, each(l, func(x image.Slot) []string {
				m := cmp.Or(x.Manifest, &image.Manifest{})
				return []string{x.Name, cmp.Or(state(x), none), cmp.Or(m.Version, none), cmp.Or(utc(m.Built), none), cmp.Or(m.FileSHA256, none)}
			}))
		}, func(s *Shell, x image.Slot) {
			m := cmp.Or(x.Manifest, &image.Manifest{})
			s.facts([][2]string{{"State", state(x)}, {"Version", m.Version}, {"Built", utc(m.Built)}, {"SHA-256", m.FileSHA256}, {"Problem", x.Error}, {"Not kept", x.Failed}})
		})
}

// peerFields are the columns of the list of WireGuard peers. Their keys are their names.
var peerFields = []field{
	{name: "Interface"}, {name: "Peer"}, instance, {name: "State"}, {name: "Handshake", right: true, rank: 2}, {name: "Endpoint", rank: 4}, {name: "Received", right: true, rank: 5}, {name: "Sent", right: true, rank: 5},
	{name: "Allowed IPs", rank: 6, shorten: cutWords},
}

func showWireGuard() *command {
	state := func(s *Shell, t netif.TunnelStatus) string {
		switch {
		case !t.Up:
			return "disabled"
		case slices.ContainsFunc(t.Sources, func(a netif.TunnelSource) bool { return a.Missing }):
			return s.paint(red, "no source address")
		}
		return s.paint(green, "up")
	}
	allowed := func(p netif.PeerStatus) string {
		var l []string
		for _, a := range p.AllowedIPs {
			l = append(l, a.String())
		}
		return strings.Join(l, " ")
	}
	return entries(command{name: "wireguard", help: "Show WireGuard peers, for all or one interface"}, "/v1/wireguard", func(t netif.TunnelStatus) string { return t.Name },
		func(s *Shell, l []netif.TunnelStatus) {
			var rows [][]string
			for _, t := range l {
				if len(t.Peers) == 0 {
					rows = append(rows, []string{t.Name, none, cmp.Or(t.Instance, vrf.Default), state(s, t), none, none, none, none, none})
				}
				rows = append(rows, each(t.Peers, func(p netif.PeerStatus) []string {
					seen := "never"
					if known(p.LastHandshake) {
						seen = ago(p.LastHandshake)
					}
					return []string{t.Name, p.PublicKey, cmp.Or(t.Instance, vrf.Default), state(s, t), seen, cmp.Or(p.Endpoint, none), amount(uint64(p.RxBytes)), amount(uint64(p.TxBytes)), cmp.Or(allowed(p), none)}
				})...)
			}
			s.sorted(peerFields, rows)
		}, func(s *Shell, t netif.TunnelStatus) {
			facts := [][2]string{{"State", state(s, t)}, {"Instance", cmp.Or(t.Instance, vrf.Default)}, {"Port", strconv.Itoa(t.ListenPort)}, {"Public key", t.PublicKey}}
			for _, a := range t.Sources {
				facts = append(facts, [2]string{"Source", a.Address.String() + map[bool]string{true: ", no interface has this address"}[a.Missing]})
			}
			s.facts(facts)
			for _, p := range t.Peers {
				s.printf("  Peer %s\n", p.PublicKey)
				s.facts([][2]string{{"  Endpoint", p.Endpoint}, {"  Last handshake", cmp.Or(utc(p.LastHandshake), "never")}, {"  Received", amount(uint64(p.RxBytes))}, {"  Sent", amount(uint64(p.TxBytes))}, {"  Allowed IPs", allowed(p)}})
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

var softwareOptions = options{{name: "sha256", value: "<checksum>", help: "Expected SHA-256 checksum of the file, required for http"},
	{name: "stage", help: "Install the image without selecting it for the next start"}}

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
		s.printf("Version %s is installed, but not used before \"request system software select\" selects it.\n", m.Version)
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

func requestSelect(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: request system software select <a|b>")
	}
	m, err := client.Post[image.Manifest](ctx, s.Client, "/v1/system/software/select", api.SelectRequest{Slot: args[0]})
	if err != nil {
		return err
	}
	s.printf("The next start uses slot %s with version %s.\n", args[0], m.Version)
	return nil
}

// OpenFile opens a file for a user of the console.
func OpenFile(name string) (io.ReadCloser, error) { return os.Open(name) }
