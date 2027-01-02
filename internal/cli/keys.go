package cli

import (
	"errors"
	"io"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/supervise"
)

const (
	ctrlC     = 0x03
	ctrlD     = 0x04
	eraseLine = 0x15 // Ctrl-U

	maxTypeAhead = 64 << 10
)

// keys reads the terminal all the time, also while a command runs, so that
// Ctrl-C can interrupt it. What else is typed meanwhile is kept for later.
//
// It also hides two oddities of the line editor, which would report Ctrl-D and
// Ctrl-C again on every following read. Here, Ctrl-D at the start of a line is
// a single end of file, and Ctrl-C erases the line.
type keys struct {
	io.Writer

	mu          sync.Mutex
	changed     sync.Cond
	queue       []byte
	err         error
	closed      bool        // nobody will read any more
	reading     bool        // someone waits for input
	typing      bool        // something was typed on the current line
	interrupt   func()      // the running command, if any
	interrupted bool        // since the last watch
	live        chan<- byte // gets all keys instead of the queue
	endless     bool        // the running command only ends with Ctrl-C

	used    time.Time // when the user has last pressed a key, or could not
	locked  bool      // the session has a lock on the configuration
	leaving string    // that the session ends soon, unless a key is pressed
}

func newKeys(rw io.ReadWriter) *keys {
	k := &keys{Writer: rw, used: time.Now()}
	k.changed.L = &k.mu
	supervise.Go("cli", func() { k.pump(rw) })
	return k
}

func (k *keys) pump(r io.Reader) {
	buf := make([]byte, 256)
	for {
		n, err := r.Read(buf)
		k.mu.Lock()
		if n > 0 {
			k.used, k.leaving = time.Now(), ""
		}
		for _, b := range buf[:n] {
			switch {
			case b == ctrlC && k.interrupt != nil && !k.reading:
				k.interrupt()
				k.interrupted = true
			case k.live != nil:
				select {
				case k.live <- b:
				default: // nobody types that fast
				}
			default:
				for len(k.queue) >= maxTypeAhead && !k.closed {
					k.changed.Wait()
				}
				if !k.closed {
					k.queue = append(k.queue, b)
				}
			}
		}
		if err != nil {
			if k.err == nil {
				k.err = err
			}
			if k.live != nil { // the user is gone
				close(k.live)
				k.live = nil
			}
			if k.endless && k.interrupt != nil { // only the user could have ended it
				k.interrupt()
			}
		}
		k.changed.Broadcast()
		k.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// close ends the use of the keys. Reading goes on until there is no more, but
// nothing is kept.
func (k *keys) close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.closed, k.queue = true, nil
	k.changed.Broadcast()
}

// during sets what Ctrl-C calls while a command runs. nil ends that.
func (k *keys) during(interrupt func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.interrupt = interrupt
	k.endless = false
	k.used = time.Now()
	if interrupt != nil && (errors.Is(k.err, errIdle) || client.IsUnauthorized(k.err)) {
		interrupt()
	}
}

// watch sends all keys to a channel until the returned function is called. The
// channel is closed if there will be no more.
func (k *keys) watch() (ch <-chan byte, done func()) {
	c := make(chan byte, 16)
	k.set(c)
	k.mu.Lock()
	k.interrupted = false
	k.mu.Unlock()
	return c, func() {
		k.set(nil)
		// What was typed ahead is for whoever reads next, but Ctrl-C takes it back.
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.interrupted {
			return
		}
		for {
			select {
			case b, more := <-c:
				if !more {
					return
				}
				k.queue = append(k.queue, b)
			default:
				k.changed.Broadcast()
				return
			}
		}
	}
}

func (k *keys) set(c chan<- byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.err != nil && c != nil {
		close(c)
		c = nil
	}
	k.live = c
	k.used = time.Now()
}

func (k *keys) Read(p []byte) (int, error) {
	if len(p) == 0 {
		// The line editor does this, again and again, when an escape sequence
		// has filled its buffer.
		return 0, io.ErrShortBuffer
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reading = true
	for len(k.queue) == 0 && k.err == nil {
		k.changed.Wait()
	}
	k.reading = false
	if len(k.queue) == 0 {
		return 0, k.err
	}
	defer k.changed.Broadcast()
	n := 0
	for n < len(p) && len(k.queue) > 0 {
		b := k.queue[0]
		if b == ctrlD && !k.typing {
			if n > 0 { // deliver what came before first
				return n, nil
			}
			k.queue = k.queue[1:]
			return 0, io.EOF
		}
		k.queue = k.queue[1:]
		switch b {
		case ctrlD:
			continue
		case ctrlC:
			b = eraseLine
		}
		k.typing = b != '\r' && b != '\n' && b != eraseLine
		p[n] = b
		n++
	}
	if n == 0 { // only ignored keys
		return 0, nil
	}
	return n, nil
}
