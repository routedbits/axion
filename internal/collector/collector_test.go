package collector_test

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/apitest"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/clock"
	"github.com/routedbits/axion/internal/collector"
	"github.com/routedbits/axion/internal/features/routing"
	"github.com/routedbits/axion/internal/memguard"
)

func text(t *testing.T, s collector.Sources) string {
	t.Helper()
	var b strings.Builder
	if err := s.Collect(context.Background()).WriteText(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func sources(t *testing.T) (collector.Sources, *apitest.Machine) {
	_, m := apitest.New(t)
	return collector.Sources{Status: m, Routing: m, Firewall: m, NAT: apitest.NAT{}, NAT64: apitest.NAT64{}, Gateways: apitest.Gateways{}, DHCPRelay: apitest.DHCPRelay{}, Maintenance: apitest.Maintenance{M: m}, Places: apitest.Places, LLDP: apitest.LLDP{}, VRRP: apitest.VRRP{}, DNS: apitest.DNS{M: m}, SFlow: apitest.SFlow{}, Platform: m, Health: m, Logs: m.Log, Certificates: m, Authorities: apitest.Authorities, Backups: apitest.Backups{M: m}, DynamicDNS: apitest.DynamicDNS{}, Memory: apitest.Memory{M: m}, Clock: apitest.Clock{}, CPU: apitest.CPU{}, Sources: func() ([]auth.Source, uint64) {
		return []auth.Source{{Source: "192.0.2.1", Failures: 9, LockedUntil: time.Now()}, {Source: "192.0.2.2", Failures: 1}}, 12
	}, Log: slog.New(slog.DiscardHandler)}, m
}

func TestCollect(t *testing.T) {
	s, _ := sources(t)
	out := text(t, s)
	for _, want := range []string{
		`axion_system_cpu_percent 42`, `axion_cpu_seconds_total{cpu="1",mode="packets"} 94`,
		`axion_service_healthy{service="axion"} 0`, `axion_service_restarts_total{service="ntp"} 1`, `axion_service_memory_ends_total{service="bird"} 1`,
		`axion_interface_up{interface="eth0",routing_instance="default"} 1`,
		`axion_interface_up{interface="dum0",routing_instance="default"} 0`,
		`axion_bond_member_active{interface="eth2",bond="bond0"} 1`,
		`axion_bond_member_active{interface="eth3",bond="bond0"} 0`,
		`axion_machine_info{manufacturer="ACME",model="Router 9",firmware="1.2"} 1`,
		`axion_pluggable_info{interface="eth0",type="SFP",vendor="ACME",part="LR",serial="S1"} 1`,
		`axion_pluggable_state{interface="eth0",reading="rx_power",lane="1"} 1`,
		`axion_pluggable_state{interface="eth0",reading="temperature"`,
		`axion_pluggable_limit{interface="eth0",reading="rx_power",limit="low_warning"} -18`,
		`axion_pluggable_rx_power_dbm{interface="eth0",lane="1"} -19`,
		`axion_bgp_session_up{neighbor="192.0.2.3",as="65002",routing_instance="default"} 0`,
		`axion_bgp_routes_accepted{neighbor="192.0.2.2",as="65001",routing_instance="default",family="inet"} 3`,
		`axion_bgp_session_state{neighbor="192.0.2.2",as="65001",routing_instance="default"} 6`, `axion_bgp_session_state{neighbor="192.0.2.3",as="65002",routing_instance="default"} 3`,
		`axion_bgp_session_info{neighbor="192.0.2.2",as="65001",routing_instance="default",group="transit",type="external",interface="eth0"} 1`,
		`axion_bgp_session_down_info{neighbor="192.0.2.3",as="65002",routing_instance="default",reason="connection_refused"} 1`,
		`axion_bgp_updates_rejected_total{neighbor="192.0.2.2",as="65001",routing_instance="default",family="inet",reason="policy"} 1`,
		`axion_routing_connection_up{kind="bmp",name="collector"} 0`,
		`axion_certificate_valid{certificate="new"} 0`, `axion_certificate_authority_expiry_timestamp_seconds{authority="internal"} `, `axion_certificate_authority_expiry_timestamp_seconds{authority="lab"} `, `axion_backup_success{backup="repo"} 0`, `axion_dynamic_dns_success{name="edge1.example.net"} 1`, `axion_dynamic_dns_success{name="lab.example.net"} 0`, `axion_login_failures_total 12`, `axion_bgp_held 1`, `axion_clock_synchronized 1`, `axion_gateway_up{address="192.0.2.1",routing_instance="default"} 1`, `axion_gateway_up{address="fe80::1",interface="eth1",routing_instance="red"} 0`, `axion_clock_offset_seconds 0.0015`, `axion_memory_stalled_ratio 0.015`, `axion_login_locked_sources 1`, `axion_backup_waiting_commits{backup="repo"} 2`, `axion_certificate_expiry_timestamp_seconds{certificate="web"} `,
		`axion_routes_destinations{routing_instance="red",family="inet6"} 1`,
		`axion_firewall_packets_total{filter="F",term="T"} 1`, `axion_firewall_excess_packets_total{filter="F",term="CUSTOMER"} 4711`, `axion_firewall_excess_bytes_total{filter="F",term="CUSTOMER"} 6.291456e+06`, `axion_nat_connections_total{direction="source",rule="LAN"} 42`,
		`axion_wireguard_last_handshake_timestamp_seconds{`,
		`axion_dhcp_relay_messages_total{interface="eth1",family="inet",kind="request"} 12`,
		`axion_lldp_neighbors{interface="eth0"} 1`,
		`axion_dns_up{server="ns2"} 0`,
		`axion_dns_announced{server="ns1"} 1`,
		`axion_dns_zone_loaded{server="ns1",zone="example.net"} 1`,
		`axion_dns_zone_edited_records{server="ns1",zone="example.org"} 2`,
		`axion_dns_zone_contents_info{server="ns1",zone="example.net",sha256="` + strings.Repeat("0123abcd", 8) + `"} 1`,
		`axion_dns_signatures_expiry_timestamp_seconds{server="ns1",zone="example.net"} 1.7998416e+09`,
		"\naxion_maintenance 1\n", `axion_maintenance{routing_instance="red",neighbor="192.0.2.3"} 1`, `axion_maintenance{routing_instance="default",neighbor="fe80::1%eth1"} 1`, `axion_maintenance_interface{interface="eth1"} 1`, `axion_maintenance_interface{interface="gre1"} 1`, `axion_maintenance_gateway{address="192.0.2.1",routing_instance="default"} 1`,
		`axion_vrrp_state{state="standby",interface="eth1",group="10",family="inet6"} 1`, `axion_vrrp_priority{interface="eth1",group="10",family="inet6"} 50`,
		"\naxion_nat64_clients 2\n", `axion_nat64_dropped_packets_total{reason="sessions-limit"} 1500`,
		`axion_sflow_samples_total{interface="eth0"} 81234`, `axion_sflow_lost_samples_total 12`, `axion_sflow_failed_datagrams_total{collector="billing"} 7`,
		`axion_log_messages_total{source="kernel",level="error"} 1`,
		`axion_collect_success{part="bgp"} 1`,
	} {
		if !strings.Contains(out, want+"\n") && !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
	// These say which router it is, and come from the one who sends or collects.
	if l := regexp.MustCompile(`.*[{,](instance|job)=.*`).FindString(out); l != "" {
		t.Errorf("a label of Prometheus is taken: %s", l)
	}
}

// off has sessions that are down for reasons of this router.
type off struct{ *apitest.Machine }

func (off) Sessions(context.Context) ([]*bird.Session, error) {
	return []*bird.Session{
		{Neighbor: "fe80::1%eth0", PeerAS: 65000, LocalAS: 65000, State: "Down", Disabled: true},
		{Neighbor: "198.51.100.77", PeerAS: 65001, LocalAS: 65000, State: "Down", Disabled: true},
		{Neighbor: "203.0.113.1", PeerAS: 65002, LocalAS: 65000, State: "Down", LastError: "Automatic shutdown: Route limit exceeded"},
		{Neighbor: "203.0.113.0/24", State: "Passive"},
	}, nil
}

// calm is a router with enough memory.
type calm struct{ apitest.Memory }

func (calm) Status() memguard.Status { return memguard.Status{} }

func TestSessionsThatAreOff(t *testing.T) {
	s, m := sources(t)
	s.Routing = off{m}
	s.Places = func() func(*bird.Session) routing.Place {
		return func(s *bird.Session) routing.Place {
			return map[string]routing.Place{"fe80::1%eth0": {Group: "peers", Disabled: true}}[s.Neighbor]
		}
	}
	for _, x := range []struct {
		memory api.Memory
		want   string
	}{{s.Memory, "memory"}, {calm{}, "maintenance"}} {
		s.Memory = x.memory
		out := text(t, s)
		for _, want := range []string{
			`axion_bgp_session_info{neighbor="fe80::1%eth0",as="65000",routing_instance="default",group="peers",type="internal",interface="eth0"} 1`,
			`axion_bgp_session_info{neighbor="203.0.113.1",as="65002",routing_instance="default",type="external"} 1`,
			`axion_bgp_session_down_info{neighbor="fe80::1%eth0",as="65000",routing_instance="default",reason="disabled"} 1`,
			`axion_bgp_session_down_info{neighbor="198.51.100.77",as="65001",routing_instance="default",reason="` + x.want + `"} 1`,
			`axion_bgp_session_down_info{neighbor="203.0.113.1",as="65002",routing_instance="default",reason="prefix_limit"} 1`,
		} {
			if !strings.Contains(out, want+"\n") {
				t.Errorf("missing %s", want)
			}
		}
		if strings.Contains(out, "203.0.113.0/24") {
			t.Error("a range counts as a session")
		}
	}
}

type alone struct{ apitest.Clock }

func (alone) Status() clock.Status { return clock.Status{Problem: "no NTP server is configured"} }

func TestClockWithoutServers(t *testing.T) {
	s, _ := sources(t)
	s.Clock = alone{}
	if out := text(t, s); strings.Contains(out, "axion_clock") {
		t.Error("there is a clock that follows nobody")
	}
}

type broken struct{ *apitest.Machine }

func (broken) Sessions(context.Context) ([]*bird.Session, error) { return nil, errors.New("down") }
func (broken) Summary(context.Context) (bird.Summary, error) {
	return bird.Summary{}, errors.New("down")
}

func TestOneFailureDoesNotHideTheRest(t *testing.T) {
	s, m := sources(t)
	s.Routing = broken{m}
	out := text(t, s)
	for _, want := range []string{`axion_collect_success{part="bgp"} 0`, `axion_collect_success{part="routes"} 0`, "axion_interface_up{"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
}

// forgetful does not keep what import policies reject, as without keep-received.
type forgetful struct{ *apitest.Machine }

func (f forgetful) Sessions(ctx context.Context) ([]*bird.Session, error) {
	l, err := f.Machine.Sessions(ctx)
	for _, s := range l {
		for _, x := range s.Families {
			x.Kept = false
		}
	}
	return l, err
}

func TestUnknownRejectedRoutes(t *testing.T) {
	s, m := sources(t)
	const metric = "axion_bgp_routes_rejected{"
	if !strings.Contains(text(t, s), metric) {
		t.Error("rejected routes are missing although they are kept")
	}
	s.Routing = forgetful{m}
	if strings.Contains(text(t, s), metric) {
		t.Error("the number of rejected routes is unknown, but there is one")
	}
}
