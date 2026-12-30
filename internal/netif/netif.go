// Package netif manages network interfaces through netlink.
package netif

import (
	"net/netip"
	"time"
)

// Kinds of interfaces.
const (
	Ethernet  = "ethernet"
	Dummy     = "dummy"
	WireGuard = "wireguard"
)

// Link is the state of an interface.
type Link struct {
	Name      string         `json:"name"`
	Kind      string         `json:"kind"`
	Up        bool           `json:"up"`      // administratively enabled
	Carrier   bool           `json:"carrier"` // able to pass traffic
	MTU       int            `json:"mtu"`
	MAC       string         `json:"mac,omitempty"`
	Addresses []netip.Prefix `json:"addresses"`
	RxBytes   uint64         `json:"rx_bytes"`
	TxBytes   uint64         `json:"tx_bytes"`
	RxPackets uint64         `json:"rx_packets"`
	TxPackets uint64         `json:"tx_packets"`
	RxErrors  uint64         `json:"rx_errors"`
	TxErrors  uint64         `json:"tx_errors"`
}

// Tunnel is the desired configuration of a WireGuard interface.
type Tunnel struct {
	PrivateKey string
	ListenPort int // 0 picks a free port
	Peers      []Peer
}

// Peer is the desired configuration of a WireGuard peer.
type Peer struct {
	PublicKey    string
	PresharedKey string         // optional
	Endpoint     netip.AddrPort // optional
	AllowedIPs   []netip.Prefix
	Keepalive    time.Duration
}

// TunnelStatus is the state of a WireGuard interface.
type TunnelStatus struct {
	Name       string       `json:"name"`
	PublicKey  string       `json:"public_key"`
	ListenPort int          `json:"listen_port"`
	Peers      []PeerStatus `json:"peers"`
}

// PeerStatus is the state of a WireGuard peer.
type PeerStatus struct {
	PublicKey     string         `json:"public_key"`
	Endpoint      string         `json:"endpoint,omitempty"`
	AllowedIPs    []netip.Prefix `json:"allowed_ips"`
	LastHandshake time.Time      `json:"last_handshake"`
	RxBytes       int64          `json:"rx_bytes"`
	TxBytes       int64          `json:"tx_bytes"`
}

// Backend is the part of the kernel that the interfaces feature needs.
type Backend interface {
	Links() ([]Link, error)
	Create(name, kind string) error
	Delete(name string) error
	SetMTU(name string, mtu int) error
	SetUp(name string, up bool) error
	AddAddress(name string, a netip.Prefix) error
	DelAddress(name string, a netip.Prefix) error
	SetTunnel(name string, t Tunnel) error
	Tunnels() ([]TunnelStatus, error)
}
