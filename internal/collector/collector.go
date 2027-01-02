// Package collector describes the state of the router as metrics.
package collector

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/features/routing"
	"github.com/routedbits/axion/internal/hardware"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/metrics"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/vrf"
	"github.com/routedbits/axion/internal/vrrp"
)

// Sources is where the state comes from.
type Sources struct {
	Status      api.Status
	Routing     api.Routing
	Firewall    api.Firewall
	NAT         api.NAT
	NAT64       api.NAT64
	Platform    api.Platform
	Health      api.Health
	Memory      api.Memory
	Clock       api.Clock
	CPU         api.CPU
	Gateways    api.Gateways
	Maintenance api.Maintenance
	// Places returns a function that finds BGP sessions in the configuration, see routing.Places.
	Places       func() func(*bird.Session) routing.Place
	DHCPRelay    api.DHCPRelay
	LLDP         api.LLDP
	DNS          api.DNS
	VRRP         api.VRRP
	SFlow        api.SFlow
	Logs         *logs.Buffer
	Certificates api.Certificates
	Backups      api.Backups
	DynamicDNS   api.DynamicDNS
	// Authorities lists the certificates of private authorities.
	Authorities func() []outbound.AuthorityStatus
	// Sources lists failed logins, see auth.Authenticator.
	Sources func() ([]auth.Source, uint64)
	Log     *slog.Logger

	links func() ([]netif.Link, error) // asks the kernel only once for all parts
}

const timeout = 10 * time.Second

func boolean(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func instance(name string) string {
	if name == "" {
		return vrf.Default
	}
	return name
}

// Collect gathers everything. What fails is missing from the result, so that
// one broken component does not blind the monitoring.
func (s Sources) Collect(ctx context.Context) *metrics.Set {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	m := &metrics.Set{}
	s.links = sync.OnceValues(s.Status.Links)
	for _, part := range []struct {
		name string
		f    func(context.Context, *metrics.Set) error
	}{
		{"system", s.system}, {"services", s.services}, {"interfaces", s.interfaces}, {"pluggables", s.pluggables},
		{"wireguard", s.wireguard}, {"bgp", s.bgp}, {"routes", s.routes}, {"firewall", s.firewall}, {"nat", s.nat}, {"nat64", s.nat64}, {"logs", s.logs}, {"certificates", s.certificates}, {"backup", s.backups}, {"dynamic-dns", s.dynamicDNS}, {"logins", s.logins}, {"memory", s.memory}, {"clock", s.clock}, {"cpu", s.cpu}, {"gateways", s.gateways}, {"dhcp-relay", s.dhcpRelay}, {"lldp", s.lldp}, {"maintenance", s.maintenance}, {"dns", s.dns}, {"vrrp", s.vrrp}, {"sflow", s.sflow},
	} {
		err := part.f(ctx, m)
		if err != nil {
			s.Log.Debug("metrics are incomplete", "part", part.name, "error", err)
		}
		m.Add("axion_collect_success", metrics.Gauge, "Whether this part of the metrics is complete", boolean(err == nil), "part", part.name)
	}
	return m
}

func (s Sources) system(_ context.Context, m *metrics.Set) error {
	i, err := s.Platform.Info()
	if err != nil {
		return err
	}
	m.Add("axion_info", metrics.Gauge, "Version of the system", 1, "version", i.Version, "kernel", i.Kernel, "slot", i.Slot)
	if x := i.Machine; x != (hardware.Identity{}) {
		m.Add("axion_machine_info", metrics.Gauge, "Machine that the system runs on", 1, "manufacturer", x.Manufacturer, "model", x.Model, "firmware", x.Firmware)
	}
	gauge := func(name, help string, v float64) { m.Add("axion_system_"+name, metrics.Gauge, help, v) }
	gauge("uptime_seconds", "Time since the start", float64(i.Uptime))
	gauge("memory_total_bytes", "Installed memory", float64(i.MemoryTotal))
	gauge("memory_available_bytes", "Memory available to programs", float64(i.MemoryFree))
	gauge("swap_total_bytes", "Size of the compressed swap in memory", float64(i.SwapTotal))
	gauge("swap_free_bytes", "Unused part of the swap", float64(i.SwapFree))
	gauge("cpu_percent", "Usage of all CPUs", i.CPUPercent)
	gauge("load1", "Average load over one minute", i.Load)
	return nil
}

func (s Sources) cpu(_ context.Context, m *metrics.Set) error {
	for _, p := range s.CPU.Usage().Processors {
		for _, x := range []struct {
			mode string
			v    float64
		}{{"programs", p.Seconds.Programs}, {"kernel", p.Seconds.Kernel}, {"packets", p.Seconds.Packets}, {"disk", p.Seconds.Disk}, {"stolen", p.Seconds.Stolen}, {"idle", p.Seconds.Idle}} {
			m.Add("axion_cpu_seconds_total", metrics.Counter, "CPU time of each processor by category", x.v, "cpu", p.Name, "mode", x.mode)
		}
	}
	return nil
}

func (s Sources) services(_ context.Context, m *metrics.Set) error {
	l, err := s.Health.Services()
	for _, x := range l {
		m.Add("axion_service_healthy", metrics.Gauge, "Whether the service is healthy", boolean(x.Healthy), "service", x.Name)
		m.Add("axion_service_restarts_total", metrics.Counter, "Restarts since the management daemon started", float64(x.Restarts), "service", x.Name)
		if x.Part {
			continue // nobody knows what it uses
		}
		m.Add("axion_service_memory_bytes", metrics.Gauge, "Resident memory", float64(x.Memory), "service", x.Name)
		m.Add("axion_service_swapped_bytes", metrics.Gauge, "Compressed memory of the service", float64(x.Swapped), "service", x.Name)
		m.Add("axion_service_cpu_seconds_total", metrics.Counter, "Used CPU time", x.CPU, "service", x.Name)
		if l := x.Limit; l != nil {
			m.Add("axion_service_memory_limit_bytes", metrics.Gauge, "Memory limit of the service", float64(l.Max), "service", x.Name)
			m.Add("axion_service_memory_limit_used_bytes", metrics.Gauge, "Memory that counts toward the limit", float64(l.Used), "service", x.Name)
			m.Add("axion_service_memory_ends_total", metrics.Counter, "Processes of the service that the kernel terminated because of insufficient memory", float64(l.Ends), "service", x.Name)
		}
	}
	return err
}

func (s Sources) interfaces(_ context.Context, m *metrics.Set) error {
	l, err := s.links()
	for _, x := range l {
		if x.Kind == netif.VRF {
			continue
		}
		labels := []string{"interface", x.Name, "routing_instance", instance(x.Instance)}
		m.Add("axion_interface_up", metrics.Gauge, "Whether the interface passes traffic", boolean(x.Up && x.Carrier), labels...)
		if b := x.Member; b != nil {
			m.Add("axion_bond_member_active", metrics.Gauge, "Whether the member of an aggregated interface carries traffic", boolean(b.Active), "interface", x.Name, "bond", b.Bond)
		}
		if x.Hardware != nil && x.Hardware.Speed > 0 {
			m.Add("axion_interface_speed_bits_per_second", metrics.Gauge, "Speed of the link", float64(x.Hardware.Speed)*1e6, labels...)
		}
		if q := x.Shaping; q != nil {
			m.Add("axion_interface_shaping_bits_per_second", metrics.Gauge, "Configured shaping rate", float64(q.Rate), labels...)
			m.Add("axion_interface_shaping_dropped_total", metrics.Counter, "Packets dropped by shaping", float64(q.Dropped), labels...)
			for _, c := range q.Classes {
				labels := append(slices.Clone(labels), "class", c.Name)
				m.Add("axion_interface_class_packets_total", metrics.Counter, "Packets by traffic class, excluding dropped packets for configured classes", float64(c.Packets), labels...)
				m.Add("axion_interface_class_bytes_total", metrics.Counter, "Bytes by traffic class, excluding dropped packets for configured classes", float64(c.Bytes), labels...)
				m.Add("axion_interface_class_dropped_total", metrics.Counter, "Packets dropped by shaping, by traffic class", float64(c.Dropped), labels...)
				if c.Maximum > 0 { // the delay is not known
					m.Add("axion_interface_class_guaranteed_bits_per_second", metrics.Gauge, "Guaranteed rate of a configured class", float64(c.Guaranteed), labels...)
					m.Add("axion_interface_class_maximum_bits_per_second", metrics.Gauge, "Maximum rate of a configured class", float64(c.Maximum), labels...)
					continue
				}
				m.Add("axion_interface_class_delay_seconds", metrics.Gauge, "Time in the queue, average of the last packets that were sent", c.Delay.Seconds(), labels...)
			}
		}
		m.Add("axion_interface_carrier_changes_total", metrics.Counter, "Number of link state changes", float64(x.CarrierChanges), labels...)
		for _, c := range []struct {
			name, help string
			rx, tx     uint64
		}{
			{"bytes", "Transferred bytes", x.RxBytes, x.TxBytes}, {"packets", "Transferred packets", x.RxPackets, x.TxPackets},
			{"errors", "Damaged packets", x.RxErrors, x.TxErrors}, {"drops", "Dropped packets", x.RxDropped, x.TxDropped},
			{"overruns", "Packets lost because the network card or its queue was full", x.RxOverrun, x.TxOverrun},
		} {
			name := "axion_interface_" + c.name + "_total"
			m.Add(name, metrics.Counter, c.help, float64(c.rx), append(labels, "direction", "in")...)
			m.Add(name, metrics.Counter, c.help, float64(c.tx), append(labels, "direction", "out")...)
		}
	}
	return err
}

func (s Sources) certificates(_ context.Context, m *metrics.Set) error {
	for _, c := range s.Certificates.Status() {
		m.Add("axion_certificate_valid", metrics.Gauge, "Whether there is a valid certificate", boolean(c.Valid), "certificate", c.Name)
		if !c.NotAfter.IsZero() {
			m.Add("axion_certificate_expiry_timestamp_seconds", metrics.Gauge, "Unix time at which the certificate expires", float64(c.NotAfter.Unix()), "certificate", c.Name)
		}
	}
	first := map[string]time.Time{}
	var names []string
	for _, a := range s.Authorities() {
		if t, ok := first[a.Name]; !ok || a.NotAfter.Before(t) {
			first[a.Name] = a.NotAfter
			if !ok {
				names = append(names, a.Name)
			}
		}
	}
	for _, name := range names {
		m.Add("axion_certificate_authority_expiry_timestamp_seconds", metrics.Gauge, "Unix time at which the first certificate of a private CA expires", float64(first[name].Unix()), "authority", name)
	}
	return nil
}

func (s Sources) memory(_ context.Context, m *metrics.Set) error {
	st := s.Memory.Status()
	m.Add("axion_memory_stalled_ratio", metrics.Gauge, "Share of the last ten seconds in which all processes were stalled by insufficient memory", st.Stalled/100)
	m.Add("axion_bgp_held", metrics.Gauge, "Whether BGP and RPKI are stopped by memory protection", boolean(!st.HeldUntil.IsZero()))
	return nil
}

func (s Sources) maintenance(_ context.Context, m *metrics.Set) error {
	const name, help = "axion_maintenance", "Whether the router, or a BGP neighbor by itself or with its interface, is out of service for maintenance"
	router, drained := slices.ContainsFunc(s.Maintenance.Work(), func(w maintenance.Work) bool { return w.Target == maintenance.Target{} }), s.Maintenance.Drained()
	for _, i := range drained.Interfaces {
		// With a name of its own: without a neighbor, the other one is about the whole router.
		m.Add("axion_maintenance_interface", metrics.Gauge, "1 for an interface in maintenance mode, directly or through the interface that it uses", 1, "interface", i)
	}
	// Routes may ask the same gateway in different ways.
	known := map[[3]string]bool{}
	for _, g := range drained.Gateways {
		k := [3]string{g.Address.String(), g.Interface, instance(g.Instance)}
		if !known[k] {
			known[k] = true
			m.Add("axion_maintenance_gateway", metrics.Gauge, "1 for a gateway of a static route over an interface in maintenance mode", 1, "address", k[0], "interface", k[1], "routing_instance", k[2])
		}
	}
	for _, n := range drained.Neighbors {
		m.Add(name, metrics.Gauge, help, 1, "routing_instance", instance(n.Instance), "neighbor", n.Neighbor)
	}
	m.Add(name, metrics.Gauge, help, boolean(router), "routing_instance", "", "neighbor", "")
	return nil
}

func (s Sources) clock(_ context.Context, m *metrics.Set) error {
	st := s.Clock.Status()
	if !st.Configured {
		return nil // there is nothing that it could follow
	}
	m.Add("axion_clock_synchronized", metrics.Gauge, "Whether the clock is synchronized with NTP servers", boolean(st.Synchronized))
	m.Add("axion_clock_offset_seconds", metrics.Gauge, "Difference to the NTP servers at the last measurement", st.Offset.Seconds())
	return nil
}

func (s Sources) gateways(_ context.Context, m *metrics.Set) error {
	// Routes may ask the same gateway in different ways. It is up if all say so.
	type gateway struct{ address, device, instance string }
	up, order := map[gateway]bool{}, []gateway{}
	for _, g := range s.Gateways.Status() {
		k := gateway{g.Address.String(), g.Interface, g.Instance}
		if before, known := up[k]; known {
			up[k] = before && g.Up
			continue
		}
		up[k], order = g.Up, append(order, k)
	}
	for _, k := range order {
		m.Add("axion_gateway_up", metrics.Gauge, "Whether the gateway of a static route responds", boolean(up[k]), "address", k.address, "interface", k.device, "routing_instance", instance(k.instance))
	}
	return nil
}

func (s Sources) dhcpRelay(_ context.Context, m *metrics.Set) error {
	for _, r := range s.DHCPRelay.Status() {
		for _, n := range []struct {
			kind  string
			count uint64
		}{{"request", r.Requests}, {"reply", r.Replies}, {"dropped", r.Dropped}, {"failed", r.Failed}} {
			m.Add("axion_dhcp_relay_messages_total", metrics.Counter, "Messages between hosts and DHCP servers", float64(n.count), "interface", r.Interface, "family", r.Family, "kind", n.kind)
		}
	}
	return nil
}

func (s Sources) vrrp(_ context.Context, m *metrics.Set) error {
	for _, g := range s.VRRP.Status() {
		labels := []string{"interface", g.Interface, "group", strconv.Itoa(g.Group), "family", g.Family}
		for _, state := range []string{vrrp.Active, vrrp.Standby, vrrp.Down} {
			v := 0.
			if g.State == state {
				v = 1
			}
			m.Add("axion_vrrp_state", metrics.Gauge, "1 for the state of this router in a group", v, append([]string{"state", state}, labels...)...)
		}
		m.Add("axion_vrrp_priority", metrics.Gauge, "Current priority, after tracking and maintenance mode", float64(g.Priority), labels...)
		m.Add("axion_vrrp_changes_total", metrics.Counter, "Number of state changes", float64(g.Changes), labels...)
	}
	return nil
}

func (s Sources) sflow(_ context.Context, m *metrics.Set) error {
	st := s.SFlow.Status()
	if len(st.Collectors) == 0 { // not configured
		return nil
	}
	for _, i := range st.Interfaces {
		m.Add("axion_sflow_samples_total", metrics.Counter, "Packets that were sampled for sFlow", float64(i.Samples), "interface", i.Name)
	}
	m.Add("axion_sflow_lost_samples_total", metrics.Counter, "Samples that were lost because of the rate limit", float64(st.Lost))
	for _, c := range st.Collectors {
		m.Add("axion_sflow_datagrams_total", metrics.Counter, "Datagrams sent to a collector", float64(c.Datagrams), "collector", c.Name)
		m.Add("axion_sflow_failed_datagrams_total", metrics.Counter, "Datagrams that could not be sent", float64(c.Failed), "collector", c.Name)
	}
	return nil
}

func (s Sources) lldp(_ context.Context, m *metrics.Set) error {
	// No names: strangers choose them, and each would be a new time series.
	count, order := map[string]int{}, []string{}
	for _, n := range s.LLDP.Neighbors() {
		if count[n.Interface]++; count[n.Interface] == 1 {
			order = append(order, n.Interface)
		}
	}
	for _, name := range order {
		m.Add("axion_lldp_neighbors", metrics.Gauge, "Number of LLDP neighbors of the interface", float64(count[name]), "interface", name)
	}
	return nil
}

func (s Sources) dns(_ context.Context, m *metrics.Set) error {
	for _, srv := range s.DNS.Status().Servers {
		labels := []string{"server", srv.Name}
		m.Add("axion_dns_up", metrics.Gauge, "Whether the DNS server answers", boolean(srv.State == dns.Answering), labels...)
		m.Add("axion_dns_announced", metrics.Gauge, "Whether the service addresses of the DNS server are active", boolean(srv.Announced), labels...)
		m.Add("axion_dns_failures_total", metrics.Counter, "Number of failures of the DNS server", float64(srv.Failures), labels...)
		for _, z := range srv.Zones {
			labels := []string{"server", srv.Name, "zone", z.Name}
			m.Add("axion_dns_zone_loaded", metrics.Gauge, "Whether the server uses the latest contents of the zone", boolean(z.Loaded), labels...)
			if z.Contents != nil {
				m.Add("axion_dns_zone_contents_info", metrics.Gauge, "Checksum of the contents of the zone as they were loaded", 1, append(slices.Clone(labels), "sha256", z.Contents.SHA256)...)
				m.Add("axion_dns_zone_changed_timestamp_seconds", metrics.Gauge, "Unix time at which the contents of the zone were loaded", float64(z.Contents.Time.Unix()), labels...)
				m.Add("axion_dns_zone_edited_records", metrics.Gauge, "Number of names and types changed on this router since the whole zone was loaded", float64(len(z.Contents.Edited)), labels...)
			}
			if !z.SignaturesUntil.IsZero() {
				m.Add("axion_dns_signatures_expiry_timestamp_seconds", metrics.Gauge, "Unix time at which the first signature of the zone expires", float64(z.SignaturesUntil.Unix()), labels...)
			}
		}
	}
	return nil
}

func (s Sources) logins(_ context.Context, m *metrics.Set) error {
	l, total := s.Sources()
	locked := 0
	for _, x := range l {
		if !x.LockedUntil.IsZero() {
			locked++
		}
	}
	m.Add("axion_login_failures_total", metrics.Counter, "Failed logins over SSH and the API", float64(total))
	m.Add("axion_login_locked_sources", metrics.Gauge, "Number of addresses that are blocked after failed logins", float64(locked))
	return nil
}

func (s Sources) dynamicDNS(_ context.Context, m *metrics.Set) error {
	for _, n := range s.DynamicDNS.Status() {
		m.Add("axion_dynamic_dns_success", metrics.Gauge, "Whether a dynamic DNS name has the current addresses of its interface", boolean(n.Error == "" && len(n.Addresses) > 0), "name", n.Name)
	}
	return nil
}

func (s Sources) backups(_ context.Context, m *metrics.Set) error {
	for _, b := range s.Backups.Status() {
		m.Add("axion_backup_success", metrics.Gauge, "Whether the last push to a git repository worked", boolean(b.Error == ""), "backup", b.Name)
		m.Add("axion_backup_waiting_commits", metrics.Gauge, "Saved configurations that are not pushed yet", float64(b.Waiting), "backup", b.Name)
		m.Add("axion_backup_waiting_files", metrics.Gauge, "Contents of zones that are not pushed yet", float64(b.WaitingFiles), "backup", b.Name)
	}
	return nil
}

func (s Sources) pluggables(_ context.Context, m *metrics.Set) error {
	l, err := s.Status.Pluggables("", false)
	for _, x := range l {
		m.Add("axion_pluggable_info", metrics.Gauge, "Module in an interface, always 1", 1, "interface", x.Interface, "type", x.Type, "vendor", x.Vendor, "part", x.Part, "serial", x.Serial)
		judge := func(name string, r netif.Reading, lane string) {
			state := map[string]float64{"ok": 0, "warning": 1, "alarm": 2}[r.State()]
			m.Add("axion_pluggable_state", metrics.Gauge, "Reading compared to the limits of the vendor: 0 ok, 1 warning, 2 alarm", state, "interface", x.Interface, "reading", name, "lane", lane)
			if r.Limits == nil || lane != "" && lane != "1" { // all lanes have the same
				return
			}
			for level, v := range r.Limits.All() {
				m.Add("axion_pluggable_limit", metrics.Gauge, "Limits of the vendor, in the unit of the reading", v, "interface", x.Interface, "reading", name, "limit", level)
			}
		}
		if x.Temperature != nil {
			judge("temperature", *x.Temperature, "")
			m.Add("axion_pluggable_temperature_celsius", metrics.Gauge, "Temperature of the module", x.Temperature.Value, "interface", x.Interface)
		}
		if x.Voltage != nil {
			judge("voltage", *x.Voltage, "")
			m.Add("axion_pluggable_voltage_volts", metrics.Gauge, "Supply voltage of the module", x.Voltage.Value, "interface", x.Interface)
		}
		for i, lane := range x.Lanes {
			number := strconv.Itoa(i + 1)
			labels := []string{"interface", x.Interface, "lane", number}
			judge("rx_power", lane.RxPower, number)
			judge("tx_power", lane.TxPower, number)
			judge("bias", lane.Bias, number)
			m.Add("axion_pluggable_rx_power_dbm", metrics.Gauge, "Received optical power", lane.RxPower.Value, labels...)
			m.Add("axion_pluggable_tx_power_dbm", metrics.Gauge, "Transmitted optical power", lane.TxPower.Value, labels...)
			m.Add("axion_pluggable_bias_milliamperes", metrics.Gauge, "Laser bias current", lane.Bias.Value, labels...)
		}
	}
	return err
}

func (s Sources) wireguard(_ context.Context, m *metrics.Set) error {
	l, err := s.Status.Tunnels()
	for _, t := range l {
		for _, p := range t.Peers {
			labels := []string{"interface", t.Name, "peer", p.PublicKey}
			if !p.LastHandshake.IsZero() {
				m.Add("axion_wireguard_last_handshake_timestamp_seconds", metrics.Gauge, "Unix time of the last handshake", float64(p.LastHandshake.Unix()), labels...)
			}
			m.Add("axion_wireguard_bytes_total", metrics.Counter, "Transferred bytes", float64(p.RxBytes), append(labels, "direction", "in")...)
			m.Add("axion_wireguard_bytes_total", metrics.Counter, "Transferred bytes", float64(p.TxBytes), append(labels, "direction", "out")...)
		}
	}
	return err
}

func (s Sources) bgp(ctx context.Context, m *metrics.Set) error {
	l, err := s.Routing.Sessions(ctx)
	if len(l) == 0 {
		return err
	}
	place := s.Places()
	links, _ := s.links() // the part for interfaces reports the error
	held := !s.Memory.Status().HeldUntil.IsZero()
	for _, x := range l {
		if strings.Contains(x.Neighbor, "/") {
			continue // waits for neighbors, which are listed on their own
		}
		labels := []string{"neighbor", x.Neighbor, "as", strconv.FormatUint(uint64(x.PeerAS), 10), "routing_instance", instance(x.Instance), "description", x.Description}
		m.Add("axion_bgp_session_up", metrics.Gauge, "Whether the session is established", boolean(x.State == "Established"), labels...)
		if t, err := time.Parse(time.RFC3339, x.Since); err == nil {
			m.Add("axion_bgp_session_state_change_timestamp_seconds", metrics.Gauge, "Unix time of the last state change", float64(t.Unix()), labels...)
		}
		m.Add("axion_bgp_session_state", metrics.Gauge, "State of the session: 1 idle, 2 connect, 3 active, 4 open sent, 5 open confirm, 6 established", float64(x.StateNumber()), labels...)
		at, kind, direct := place(x), "external", ""
		if x.PeerAS == x.LocalAS {
			kind = "internal"
		}
		if i := netif.Connected(links, x.Instance, x.Neighbor); i != nil {
			direct = i.Name
		}
		m.Add("axion_bgp_session_info", metrics.Gauge, "Group and type of a session, and the interface if the neighbor is directly connected", 1, append(labels[:len(labels):len(labels)], "group", at.Group, "type", kind, "interface", direct)...)
		if !x.Up() {
			m.Add("axion_bgp_session_down_info", metrics.Gauge, "Why a session is down", 1, append(labels[:len(labels):len(labels)], "reason", downReason(x, at, held))...)
		}
		for _, f := range x.Families {
			labels := append(labels[:len(labels):len(labels)], "family", f.Name)
			gauge := func(name, help string, v uint64) {
				m.Add("axion_bgp_routes_"+name, metrics.Gauge, help, float64(v), labels...)
			}
			gauge("accepted", "Routes that passed the import policy", f.Imported)
			if f.Kept {
				gauge("rejected", "Routes that the import policy rejected, if they are kept", f.Filtered)
			}
			gauge("active", "Routes that are the best for their destination", f.Active)
			gauge("advertised", "Routes sent to the neighbor", f.Exported)
			if f.Limit > 0 {
				gauge("limit", "Prefix limit", f.Limit)
			}
			for _, l := range f.Limits {
				switch l.Name {
				case "receive":
					gauge("receive_limit", "Limit of received routes, with those that the import policy rejects", l.Routes)
				case "export":
					gauge("advertise_limit", "Limit of advertised routes", l.Routes)
				}
			}
			if i := slices.IndexFunc(f.Changes, func(c *bird.Changes) bool { return c.Name == "import updates" }); i >= 0 {
				rejected := func(reason string, v uint64) {
					m.Add("axion_bgp_updates_rejected_total", metrics.Counter, "Received route updates that were rejected by the import policy or a limit", float64(v), append(labels, "reason", reason)...)
				}
				rejected("policy", f.Changes[i].Filtered)
				if len(f.Limits) > 0 {
					rejected("limit", f.Changes[i].Limited)
				}
			}
			m.Add("axion_bgp_updates_total", metrics.Counter, "Route updates", float64(f.UpdatesReceived), append(labels, "direction", "in")...)
			m.Add("axion_bgp_updates_total", metrics.Counter, "Route updates", float64(f.UpdatesSent), append(labels, "direction", "out")...)
			m.Add("axion_bgp_withdraws_total", metrics.Counter, "Withdrawn routes", float64(f.WithdrawsReceived), append(labels, "direction", "in")...)
			m.Add("axion_bgp_withdraws_total", metrics.Counter, "Withdrawn routes", float64(f.WithdrawsSent), append(labels, "direction", "out")...)
		}
	}
	return err
}

// downReason returns one of a fixed list. Texts of errors are only in the log: they would be new
// series without end, in part chosen by neighbors.
func downReason(s *bird.Session, at routing.Place, held bool) string {
	switch {
	case !s.Disabled:
		return s.Reason()
	case at.Disabled:
		return "disabled"
	case held:
		return "memory"
	}
	return "maintenance" // nothing else switches sessions off
}

func (s Sources) routes(ctx context.Context, m *metrics.Set) error {
	x, err := s.Routing.Summary(ctx)
	if err != nil {
		return err
	}
	for _, t := range x.Tables {
		labels := []string{"routing_instance", instance(t.Instance), "family", t.Family}
		m.Add("axion_routes_destinations", metrics.Gauge, "Destinations in the routing table", float64(t.Networks), labels...)
		m.Add("axion_routes_paths", metrics.Gauge, "Routes in the routing table", float64(t.Routes), labels...)
		m.Add("axion_routes_installed", metrics.Gauge, "Routes in the kernel", float64(t.Installed), labels...)
	}
	l, err := s.Routing.Connections(ctx)
	for _, c := range l {
		m.Add("axion_routing_connection_up", metrics.Gauge, "Whether an RPKI server or BMP collector is connected", boolean(c.Up), "kind", c.Kind, "name", c.Name)
	}
	m.Add("axion_routes_memory_bytes", metrics.Gauge, "Memory used by the routing daemon", float64(x.Memory))
	return err
}

func (s Sources) firewall(ctx context.Context, m *metrics.Set) error {
	l, err := s.Firewall.Filters(ctx)
	for _, f := range l {
		for _, t := range f.Terms {
			m.Add("axion_firewall_packets_total", metrics.Counter, "Packets that matched a term", float64(t.Packets), "filter", f.Name, "term", t.Name)
			m.Add("axion_firewall_bytes_total", metrics.Counter, "Bytes that matched a term", float64(t.Bytes), "filter", f.Name, "term", t.Name)
			if t.MaximumRate > 0 {
				m.Add("axion_firewall_excess_packets_total", metrics.Counter, "Packets dropped above the maximum-rate of the term", float64(t.ExcessPackets), "filter", f.Name, "term", t.Name)
				m.Add("axion_firewall_excess_bytes_total", metrics.Counter, "Bytes dropped above the maximum-rate of the term", float64(t.ExcessBytes), "filter", f.Name, "term", t.Name)
			}
		}
	}
	return err
}

func (s Sources) nat(ctx context.Context, m *metrics.Set) error {
	l, err := s.NAT.Rules(ctx)
	for _, r := range l {
		m.Add("axion_nat_connections_total", metrics.Counter, "Connections that matched a NAT rule", float64(r.Connections), "direction", r.Direction, "rule", r.Name)
	}
	return err
}

func (s Sources) nat64(ctx context.Context, m *metrics.Set) error {
	x, err := s.NAT64.Recent(ctx)
	if err != nil || !x.Enabled {
		return err
	}
	m.Add("axion_nat64_clients", metrics.Gauge, "IPv6 hosts that use NAT64", float64(x.Clients))
	m.Add("axion_nat64_clients_limit", metrics.Gauge, "How many there may be", float64(x.Limit))
	for _, d := range []struct {
		reason string
		n      uint64
	}{
		{"unsupported", x.Unsupported}, {"clients-limit", x.Full}, {"network-limit", x.Crowded}, {"unknown-client", x.Unknown},
		{"source", x.Sources}, {"destination", x.Destinations}, {"sessions-limit", x.Excess}, {"unsolicited", x.Unsolicited},
	} {
		m.Add("axion_nat64_dropped_packets_total", metrics.Counter, "Packets that NAT64 has dropped or refused", float64(d.n), "reason", d.reason)
	}
	return nil
}

func (s Sources) logs(_ context.Context, m *metrics.Set) error {
	for k, n := range s.Logs.Counts() {
		m.Add("axion_log_messages_total", metrics.Counter, "Log messages", float64(n), "source", k.Source, "level", k.Level.String())
	}
	return nil
}
