package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/auth"
)

// quota limits how much happens at the same time, so that one user cannot take
// everything from the others.
type quota struct {
	perUser, total int

	mu   sync.Mutex
	used map[string]int
	all  int
}

func (q *quota) take(user string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.all >= q.total || q.used[user] >= q.perUser {
		return false
	}
	if q.used == nil {
		q.used = map[string]int{}
	}
	q.all++
	q.used[user]++
	return true
}

func (q *quota) give(user string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.all--
	if q.used[user]--; q.used[user] == 0 {
		delete(q.used, user)
	}
}

// quotaPatience is shorter in tests.
var quotaPatience = 10 * time.Second

var errBusy = failure{http.StatusServiceUnavailable, errors.New("too many requests like this at the same time, try again")}

// wait takes a place as soon as there is one.
func (q *quota) wait(ctx context.Context, user string) error {
	for end := time.Now().Add(quotaPatience); !q.take(user); {
		if time.Now().After(end) {
			return errBusy
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return nil
}

const (
	maxClients    = 128 // connections of a listener
	maxFromSource = 32
)

// clients limits the connections to a listener. If there are too many, the
// oldest one that has not proven who it is makes room.
type clients struct {
	net.Listener
	pool *pool
}

type pool struct {
	mu   sync.Mutex
	open []*clientConn // the oldest first
}

type clientConn struct {
	net.Conn
	pool   *pool
	source netip.Prefix
	known  bool // somebody has logged in on it
}

func (l clients) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if p := l.pool.admit(c); p != nil {
			return p, nil
		}
		_ = c.Close()
	}
}

func (p *pool) admit(c net.Conn) *clientConn {
	n := &clientConn{Conn: c, pool: p}
	n.source, _ = auth.SourceOf(c.RemoteAddr().String())
	p.mu.Lock()
	defer p.mu.Unlock()
	same, oldest := 0, -1
	for i, o := range p.open {
		if o.source == n.source {
			same++
		}
		if oldest < 0 && !o.known {
			oldest = i
		}
	}
	if same >= maxFromSource {
		return nil
	}
	if len(p.open) >= maxClients {
		if oldest < 0 {
			return nil
		}
		_ = p.open[oldest].Conn.Close()
		p.open = slices.Delete(p.open, oldest, oldest+1)
	}
	p.open = append(p.open, n)
	return n
}

func (c *clientConn) Close() error {
	c.pool.mu.Lock()
	c.pool.open = slices.DeleteFunc(c.pool.open, func(o *clientConn) bool { return o == c })
	c.pool.mu.Unlock()
	return c.Conn.Close()
}

// withConn makes the connection known to requests, for trust.
func withConn(ctx context.Context, c net.Conn) context.Context {
	if t, ok := c.(interface{ NetConn() net.Conn }); ok { // TLS
		c = t.NetConn()
	}
	return context.WithValue(ctx, connKey, c)
}

// trust notes that a request came from somebody who may be here.
func trust(ctx context.Context) {
	if c, ok := ctx.Value(connKey).(*clientConn); ok {
		c.pool.mu.Lock()
		defer c.pool.mu.Unlock()
		c.known = true
	}
}
