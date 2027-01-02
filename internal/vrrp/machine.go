package vrrp

import (
	"net/netip"
	"time"
)

// action is what a machine wants its owner to do, in this order.
type action struct {
	// Active means to take the address, Passive to give it up.
	Active, Passive bool
	// Claim means that somebody else may have told everybody that it has the address.
	Claim bool
	// Send is the priority to send, if it is not nil.
	Send *uint8
	// Why is for people, if the state has changed.
	Why string
}

// drainingPriority is that of a router in maintenance. It is above the 1 of a router that has lost
// its uplink, as this one works. All others are better, also those that do not preempt.
const drainingPriority = 2

// machine decides who has the address, as in RFC 9568 section 6.4. It does not know the
// time, and does nothing by itself.
type machine struct {
	id       uint8
	priority uint8
	interval time.Duration
	// preempt takes the address away from any router with a lower priority, and not only from
	// one in maintenance. Neither happens before delay has passed since the start or since our
	// priority has become higher.
	preempt bool
	delay   time.Duration
	local   netip.Addr // of this router in the network

	active bool
	// peer is who was heard last, and its interval.
	peer         netip.Addr
	peerPriority uint8
	peerInterval time.Duration
	next         time.Time // send if active, otherwise take over
	patient      time.Time // no preemption before
}

func (m *machine) start(now time.Time) action {
	m.patient = now.Add(m.delay)
	m.peerInterval = m.interval
	m.next = now.Add(m.down())
	return action{}
}

// resume is start for a router that was the active one until a moment ago.
func (m *machine) resume(now time.Time) action {
	m.patient, m.peerInterval = now, m.interval
	return m.take(now, "it was active before the daemon restarted")
}

// skew makes the one with the highest priority the first to notice.
func (m *machine) skew() time.Duration {
	return time.Duration(256-int(m.priority)) * m.peerInterval / 256
}

func (m *machine) down() time.Duration { return 3*m.peerInterval + m.skew() }

func (m *machine) take(now time.Time, why string) action {
	m.active = true
	m.next = now.Add(m.interval)
	p := m.priority
	return action{Active: true, Send: &p, Why: why}
}

// tick is called when next has come.
func (m *machine) tick(now time.Time) action {
	if now.Before(m.next) {
		return action{}
	}
	if !m.active {
		why := "no active router was heard"
		switch {
		case m.peer.IsValid() && m.peerPriority == 0:
			why = m.peer.String() + " has given up"
		case m.peer.IsValid() && m.peerPriority < m.priority:
			why = "higher priority than " + m.peer.String()
		case m.peer.IsValid():
			why = m.peer.String() + " is silent"
		}
		return m.take(now, why)
	}
	// Whoever was silent for this long, such as a virtual machine that was moved, may have been
	// replaced for a moment without hearing of it.
	late := now.Sub(m.next) >= m.interval
	m.next = now.Add(m.interval)
	p := m.priority
	return action{Send: &p, Claim: late}
}

// hear is called for each valid packet with the same number from the same network.
func (m *machine) hear(now time.Time, a advertisement, from netip.Addr) action {
	m.peer, m.peerPriority = from, a.priority
	if !m.active {
		switch {
		case a.priority == 0:
			m.next = now.Add(m.skew())
		case !m.preempt && a.priority != drainingPriority || a.priority >= m.priority || now.Before(m.patient):
			m.peerInterval = a.interval
			m.next = now.Add(m.down())
		}
		return action{}
	}
	if a.priority > m.priority || a.priority == m.priority && m.local.Less(from) {
		m.active = false
		m.peerInterval = a.interval
		m.next = now.Add(m.down())
		return action{Passive: true, Why: from.String() + " has a higher priority"}
	}
	// Also if it gives up: others may have to hear who is there.
	m.next = now.Add(m.interval)
	p := m.priority
	return action{Send: &p, Claim: true}
}

// stop gives the address to somebody else at once.
func (m *machine) stop() action {
	if !m.active {
		return action{}
	}
	m.active = false
	var zero uint8
	return action{Passive: true, Send: &zero}
}

// setPriority changes it while the machine works. An active router with a lower one goes on
// until somebody with a higher one speaks up.
func (m *machine) setPriority(now time.Time, p uint8) {
	if p > m.priority {
		m.patient = now.Add(m.delay)
	}
	m.priority = p
}
