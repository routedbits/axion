package dhcprelay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
)

var (
	errInvalid = errors.New("not a valid DHCP message")
	errForeign = errors.New("not for this relay")
)

// Parts of a DHCPv4 message, RFC 2131.
const (
	offHops     = 3
	offGateway  = 24
	offOptions  = 240
	optPad      = 0
	optRelay    = 82 // RFC 3046
	optOverload = 52 // there are more options in other fields
	optKind     = 53
	leaseQuery  = 10 // to lastQuery: about the leases of others, which is for relays
	lastQuery   = 18
	optEnd      = 255
	subCircuit  = 1
	subSelect   = 5 // the network to choose an address from, RFC 3527
	bootRequest = 1
	bootReply   = 2
	maxHops     = 16
	minBootp    = 300 // old clients want as much
	maxPacket   = 1472
)

var cookie = []byte{99, 130, 83, 99}

// options4 returns the options of a message without one of them, and that one, which
// is nil if it is missing.
func options4(b []byte, without byte) (rest, found []byte, err error) {
	if len(b) < offOptions || !bytes.Equal(b[offOptions-4:offOptions], cookie) {
		return nil, nil, errInvalid
	}
	for o := b[offOptions:]; ; {
		switch {
		case len(o) == 0:
			return nil, nil, errInvalid // no end
		case o[0] == optEnd:
			return rest, found, nil
		case o[0] == optPad:
			o = o[1:]
			continue
		case len(o) < 2 || len(o) < 2+int(o[1]):
			return nil, nil, errInvalid
		}
		n := 2 + int(o[1])
		if o[0] == without {
			if found == nil {
				found = []byte{} // it is there, even if it is empty
			}
			found = append(found, o[2:n]...)
		} else {
			rest = append(rest, o[:n]...)
		}
		o = o[n:]
	}
}

// forHosts tells whether a message is one that hosts send or get, and not about the
// leases of others. What could be read in two ways is not, as servers may see another
// kind in it than this relay does.
func forHosts(b []byte) bool {
	_, kind, err := options4(b, optKind)
	if err != nil {
		return false
	}
	if kind == nil { // BOOTP, unless the kind is somewhere else
		_, more, _ := options4(b, optOverload)
		return more == nil
	}
	return len(kind) == 1 && (kind[0] < leaseQuery || kind[0] > lastQuery)
}

func build4(header, options []byte) []byte {
	b := slices.Concat(header[:offOptions], options, []byte{optEnd})
	if len(b) < minBootp {
		b = append(b, make([]byte, minBootp-len(b))...)
	}
	return b
}

// request4 makes what a server gets from the message of a client. gateway is where the
// server answers to, and network the one that the client is in, if it cannot be told from
// the gateway.
func request4(b []byte, circuit string, gateway, network netip.Addr) ([]byte, error) {
	options, relayed, err := options4(b, optRelay)
	if err != nil || b[0] != bootRequest {
		return nil, errInvalid
	}
	// Only hosts on the cable. Whoever claims to be a relay already, is not trusted.
	if relayed != nil || !bytes.Equal(b[offGateway:offGateway+4], make([]byte, 4)) {
		return nil, errForeign
	}
	if !forHosts(b) || b[offHops] >= maxHops {
		return nil, errForeign
	}
	info := append([]byte{subCircuit, byte(len(circuit))}, circuit...)
	if network.IsValid() {
		info = append(append(info, subSelect, 4), network.AsSlice()...)
	}
	out := build4(b, slices.Concat(options, []byte{optRelay, byte(len(info))}, info))
	if len(out) > maxPacket {
		return nil, errInvalid
	}
	out[offHops]++
	copy(out[offGateway:], gateway.AsSlice())
	return out, nil
}

// reply4 makes what a client gets from the answer of a server, and tells which interface
// the client is at. circuit is empty if the server did not repeat it.
func reply4(b []byte) (out []byte, circuit string, gateway netip.Addr, err error) {
	options, info, err := options4(b, optRelay)
	if err != nil || b[0] != bootReply {
		return nil, "", gateway, errInvalid
	}
	if !forHosts(b) {
		return nil, "", gateway, errForeign
	}
	for len(info) >= 2 && len(info) >= 2+int(info[1]) {
		if info[0] == subCircuit {
			circuit = string(info[2 : 2+int(info[1])])
		}
		info = info[2+int(info[1]):]
	}
	gateway, _ = netip.AddrFromSlice(b[offGateway : offGateway+4])
	return build4(b, options), circuit, gateway, nil
}

// Parts of a DHCPv6 message, RFC 8415.
const (
	relayForward = 12
	relayReply   = 13
	offPeer      = 18
	offRelayed   = 34
	optMessage   = 9
	optInterface = 18
)

// Messages that only servers send, or only clients. Others are passed in both directions,
// as there may be new ones (RFC 7283).
var (
	fromServer = []byte{0, 2, 7, 10, relayForward, relayReply}
	fromClient = []byte{0, 1, 3, 4, 5, 6, 8, 9, 11, relayForward, relayReply}
	// Between servers and relays, such as questions for the leases of others, and the
	// registration of addresses (36 and 37), which needs more from a relay.
	notHosts = []byte{14, 15, 16, 17, 18, 19, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37}
)

// isReply tells whether a message is for relays from servers.
func isReply(b []byte, v6 bool) bool {
	return len(b) > 0 && (v6 && b[0] == relayReply || !v6 && b[0] == bootReply)
}

// request6 wraps the message of a client for a server.
func request6(b []byte, circuit string, link, client netip.Addr) ([]byte, error) {
	if len(b) < 4 || slices.Contains(fromServer, b[0]) || slices.Contains(notHosts, b[0]) || len(b) > maxPacket-offRelayed-8-len(circuit) {
		return nil, errInvalid
	}
	if !client.IsLinkLocalUnicast() {
		return nil, errForeign
	}
	out := slices.Concat([]byte{relayForward, 0}, link.AsSlice(), client.WithZone("").AsSlice())
	for _, o := range []struct {
		code  uint16
		value []byte
	}{{optInterface, []byte(circuit)}, {optMessage, b}} {
		out = binary.BigEndian.AppendUint16(out, o.code)
		out = binary.BigEndian.AppendUint16(out, uint16(len(o.value)))
		out = append(out, o.value...)
	}
	return out, nil
}

// reply6 unwraps the answer of a server.
func reply6(b []byte) (out []byte, circuit string, link, client netip.Addr, err error) {
	if len(b) < offRelayed || b[0] != relayReply {
		return nil, "", link, client, errInvalid
	}
	link, _ = netip.AddrFromSlice(b[2:offPeer])
	client, _ = netip.AddrFromSlice(b[offPeer:offRelayed])
	for o := b[offRelayed:]; len(o) > 0; {
		if len(o) < 4 {
			return nil, "", link, client, errInvalid
		}
		code, n := binary.BigEndian.Uint16(o), 4+int(binary.BigEndian.Uint16(o[2:]))
		if len(o) < n {
			return nil, "", link, client, errInvalid
		}
		switch code {
		case optInterface:
			circuit = string(o[4:n])
		case optMessage:
			out = o[4:n]
		}
		o = o[n:]
	}
	if len(out) < 4 || slices.Contains(fromClient, out[0]) || slices.Contains(notHosts, out[0]) {
		return nil, "", link, client, errInvalid
	}
	if !client.IsLinkLocalUnicast() {
		return nil, "", link, client, errForeign
	}
	return out, circuit, link, client, nil
}
