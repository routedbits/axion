package sflow

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// Formats of sFlow version 5, https://sflow.org/sflow_version_5.txt.
const (
	version       = 5
	flowSample    = 1
	counterSample = 2
	rawHeader     = 1 // record of a flow sample
	generic       = 1 // record of a counter sample

	protoEthernet, protoIPv4, protoIPv6 = 1, 11, 12

	// maxDatagram fits into the MTU of every path, also through a tunnel.
	maxDatagram = 1200
	// unknown is for counters that we do not have.
	unknown = 0xffffffff
)

// sample is the start of a packet.
type sample struct {
	name  string // of the interface where it was seen
	index uint32 // as the kernel numbers it
	rate  uint32 // one of how many
	out   bool   // it was leaving
	// The kernel has measured that the length is between these.
	least, most int
	protocol    uint32
	length      int // on the wire
	stripped    int // what is missing at its end
	header      []byte
}

// source counts for an interface.
type source struct {
	flows, counters uint32 // sequence numbers
	pool            uint32 // of packets that the samples stand for, with those that were lost
	drops           uint32
}

// writer fills datagrams.
type writer struct {
	agent   netip.Addr
	started time.Time
	seq     uint32
	sources map[uint32]*source

	body    []byte
	samples uint32
}

func put(b []byte, v ...uint32) []byte {
	for _, x := range v {
		b = binary.BigEndian.AppendUint32(b, x)
	}
	return b
}

func (w *writer) source(index uint32) *source {
	if w.sources[index] == nil {
		w.sources[index] = &source{}
	}
	return w.sources[index]
}

// flow adds a sample. The kernel does not say from which interface the missing ones before it
// are. Most likely it is the one that has more than its share, which is this one.
func (w *writer) flow(s *sample, missing uint32) {
	from := w.source(s.index)
	from.drops += missing
	from.pool += missing * s.rate
	from.flows++
	from.pool += s.rate
	in, out := s.index, uint32(0) // where it goes is not decided yet
	if s.out {
		in, out = out, in
	}
	padded := (len(s.header) + 3) &^ 3
	record := 16 + padded
	w.body = put(w.body, flowSample, uint32(32+8+record), from.flows, s.index, s.rate, from.pool, from.drops, in, out, 1,
		rawHeader, uint32(record), s.protocol, uint32(s.length), uint32(s.stripped), uint32(len(s.header)))
	w.body = append(w.body, s.header...)
	w.body = append(w.body, make([]byte, padded-len(s.header))...)
	w.samples++
}

// Counters are those of an interface.
type Counters struct {
	Name             string
	Index            uint32
	Ethernet         bool
	Speed            uint64 // bits per second, 0 if unknown
	FullDuplex       bool
	Up, Carrier      bool
	InBytes          uint64
	InPackets        uint64 // without multicast
	InMulticast      uint64
	InDrops          uint64
	InErrors         uint64
	OutBytes         uint64
	OutPackets       uint64
	OutDrops, OutErr uint64
}

func (w *writer) counters(c *Counters) {
	from := w.source(c.Index)
	from.counters++
	kind, duplex, status := uint32(53), uint32(0), uint32(0) // propVirtual
	if c.Ethernet {
		kind = 6 // ethernetCsmacd
	}
	if c.FullDuplex {
		duplex = 1
	}
	if c.Up {
		status |= 1
	}
	if c.Carrier {
		status |= 2
	}
	w.body = put(w.body, counterSample, 12+8+88, from.counters, c.Index, 1, generic, 88, c.Index, kind)
	w.body = binary.BigEndian.AppendUint64(w.body, c.Speed)
	w.body = put(w.body, duplex, status)
	w.body = binary.BigEndian.AppendUint64(w.body, c.InBytes)
	w.body = put(w.body, uint32(c.InPackets), uint32(c.InMulticast), unknown, uint32(c.InDrops), uint32(c.InErrors), unknown)
	w.body = binary.BigEndian.AppendUint64(w.body, c.OutBytes)
	w.body = put(w.body, uint32(c.OutPackets), unknown, unknown, uint32(c.OutDrops), uint32(c.OutErr), 0)
	w.samples++
}

// full tells whether another sample may not fit.
func (w *writer) full() bool { return len(w.body) > maxDatagram-48-72-(headerSize+20) }

// take returns the datagram and begins another one. There is none without samples.
func (w *writer) take(now time.Time) []byte {
	if w.samples == 0 {
		return nil
	}
	w.seq++
	b := put(make([]byte, 0, 48+len(w.body)), version)
	if w.agent.Is4() {
		b = put(b, 1)
	} else {
		b = put(b, 2)
	}
	b = append(b, w.agent.AsSlice()...)
	b = put(b, 0, w.seq, uint32(now.Sub(w.started).Milliseconds()), w.samples)
	b = append(b, w.body...)
	w.body, w.samples = w.body[:0], 0
	return b
}
