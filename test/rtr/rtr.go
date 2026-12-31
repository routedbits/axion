// Package rtr has a small RPKI cache for tests.
package rtr

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
)

// Origin permits an AS to announce a prefix.
type Origin struct {
	Prefix string
	Max    byte
	AS     uint32
}

// Cache is an RPKI cache.
type Cache struct {
	netip.AddrPort
	listener net.Listener
	mu       sync.Mutex
	origins  []Origin
}

// Set replaces the data. Routers get it when they ask the next time.
func (c *Cache) Set(origins []Origin) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.origins = origins
}

func (c *Cache) get() []Origin {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.origins
}

// Serve is an RPKI cache that speaks RTR (RFC 8210) up to a version, and always
// sends all it has. On newer ones it hangs up without an error message, as
// that of Cloudflare mostly does.
func Serve(t *testing.T, newest byte, origins []Origin) *Cache {
	t.Helper()
	c, err := Listen("127.0.0.1:0", newest, origins)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.listener.Close() })
	return c
}

// Listen does the same without a test, until the program ends.
func Listen(address string, newest byte, origins []Origin) (*Cache, error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	cache := &Cache{AddrPort: netip.MustParseAddrPort(l.Addr().String()), listener: l, origins: origins}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				for {
					head := make([]byte, 8)
					if _, err := io.ReadFull(c, head); err != nil {
						return
					}
					if n := binary.BigEndian.Uint32(head[4:]); n > 8 {
						_, _ = io.CopyN(io.Discard, c, int64(n-8))
					}
					if head[0] > newest {
						return
					}
					pdu := func(kind byte, body ...byte) {
						b := []byte{head[0], kind, 0, 7, 0, 0, 0, byte(8 + len(body))}
						if kind == 4 || kind == 6 || kind == 8 {
							b[3] = 0
						}
						_, _ = c.Write(append(b, body...))
					}
					if head[1] == 1 { // asks for changes: tell it to ask for everything
						pdu(8)
						continue
					}
					pdu(3)
					for _, o := range cache.get() {
						p := netip.MustParsePrefix(o.Prefix)
						kind := byte(4)
						if p.Addr().Is6() {
							kind = 6
						}
						b := append([]byte{1, byte(p.Bits()), o.Max, 0}, p.Addr().AsSlice()...)
						pdu(kind, binary.BigEndian.AppendUint32(b, o.AS)...)
					}
					end := []byte{0, 0, 0, 42}
					if head[0] > 0 {
						end = append(end, 0, 0, 14, 16, 0, 0, 2, 88, 0, 0, 28, 32) // 3600, 600, 7200
					}
					pdu(7, end...)
				}
			}()
		}
	}()
	return cache, nil
}
