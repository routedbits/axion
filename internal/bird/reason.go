package bird

import "strings"

// Reasons why a session is down. They are a fixed list, as they become a label of metrics: what
// BIRD says also depends on numbers that the neighbor sends, and on texts of the system.
const (
	ReasonConnecting     = "connecting" // no error reported, also if nobody answers
	ReasonPrefixLimit    = "prefix_limit"
	ReasonPeerLimit      = "neighbor_prefix_limit"
	ReasonPeerShutdown   = "neighbor_shutdown"
	ReasonPeerClosed     = "neighbor_closed"
	ReasonPeerError      = "neighbor_error"
	ReasonProtocolError  = "protocol_error"
	ReasonHoldTimer      = "hold_timer"
	ReasonWrongAS        = "wrong_as"
	ReasonAuthentication = "authentication"
	ReasonRefused        = "connection_refused"
	ReasonLost           = "connection_lost"
	ReasonUnreachable    = "unreachable"
	ReasonLinkDown       = "link_down"
	ReasonBFD            = "bfd"
	ReasonOther          = "other"
)

// causes are parts of the last error, in the order that they are looked for. BIRD has these
// texts in its program. Those after "Socket: " are from the C library.
var causes = []struct{ text, reason string }{
	{"Automatic shutdown: ", ReasonPrefixLimit},
	{"Hold timer expired", ReasonHoldTimer},
	{"Send hold timer expired", ReasonHoldTimer},
	{"Bad peer AS", ReasonWrongAS},
	{"Authentication fail", ReasonAuthentication},
	{"Received: Maximum number of prefixes", ReasonPeerLimit},
	{"Received: Administrative shutdown", ReasonPeerShutdown},
	{"Received: Peer de-configured", ReasonPeerShutdown},
	{"Received: Cease", ReasonPeerClosed},
	{"Received: Administrative reset", ReasonPeerClosed},
	{"Received: Connection rejected", ReasonPeerClosed},
	{"Received: Other configuration change", ReasonPeerClosed},
	{"Received: Connection collision", ReasonPeerClosed},
	{"Received: Out of Resources", ReasonPeerClosed},
	{"Received: ", ReasonPeerError},
	{"BGP Error: ", ReasonProtocolError},
	{"Connection refused", ReasonRefused},
	{"Connection closed", ReasonLost},
	{"Connection reset", ReasonLost},
	{"Broken pipe", ReasonLost},
	{"timed out", ReasonUnreachable},
	{"unreachable", ReasonUnreachable},
	{"No route to host", ReasonUnreachable},
	{"Neighbor lost", ReasonLinkDown},
	{"Link down", ReasonLinkDown},
	{"BFD session down", ReasonBFD},
}

// Reason tells why a session is down that nobody has switched off, from the last error.
func (s *Session) Reason() string {
	if s.LastError == "" {
		return ReasonConnecting
	}
	for _, c := range causes {
		if strings.Contains(s.LastError, c.text) {
			return c.reason
		}
	}
	return ReasonOther
}

// StateNumber is the state as a number of RFC 4273, from 1 for idle to 6 for established.
func (s *Session) StateNumber() int {
	switch s.State {
	case "Connect":
		return 2
	case "Active", "Passive": // the latter only waits for the neighbor
		return 3
	case "OpenSent":
		return 4
	case "OpenConfirm":
		return 5
	case "Established":
		return 6
	}
	return 1
}
