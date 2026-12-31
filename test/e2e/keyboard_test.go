//go:build e2e

package e2e

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestUSBKeyboard presses Enter on the screen's console with a USB keyboard,
// which is what servers and their management controllers have.
func TestUSBKeyboard(t *testing.T) {
	for _, tc := range []struct {
		name string
		from func(*testing.T) []string
	}{
		{"live", func(*testing.T) []string { return []string{"-cdrom", out + "axion.iso"} }},
		// The disk is not on USB, so booting does not need a USB driver.
		{"installed", func(t *testing.T) []string { return drive(installed(t)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "qmp")
			// Without the PS/2 controller, keys can only arrive over USB.
			v := boot(t, args(tc.from(t), []string{"-machine", "q35,i8042=off", "-vga", "std",
				"-device", "qemu-xhci", "-device", "usb-kbd", "-qmp", "unix:" + sock + ",server=on,wait=off"})...)
			v.expect("press Enter")
			q := dialQMP(t, sock)
			time.Sleep(5 * time.Second) // USB devices appear after the prompt may have
			before := q.screen()
			q.do("send-key", map[string]any{"keys": []any{map[string]any{"type": "qcode", "data": "ret"}}})
			// A blinking cursor changes a few bytes, the answer of the console many.
			for end := time.Now().Add(20 * time.Second); differing(before, q.screen()) < 2000; time.Sleep(time.Second) {
				if time.Now().After(end) {
					t.Fatal("the console on the screen does not answer to Enter")
				}
			}
		})
	}
}

// qmp controls a machine through the protocol of QEMU.
type qmp struct {
	t   *testing.T
	in  *json.Encoder
	out *json.Decoder
}

func dialQMP(t *testing.T, sock string) *qmp {
	t.Helper()
	c, err := net.Dial("unix", sock)
	check(t, err)
	t.Cleanup(func() { _ = c.Close() })
	check(t, c.SetDeadline(time.Now().Add(patience)))
	q := &qmp{t: t, in: json.NewEncoder(c), out: json.NewDecoder(c)}
	q.do("qmp_capabilities", nil)
	return q
}

func (q *qmp) do(command string, arguments map[string]any) {
	q.t.Helper()
	m := map[string]any{"execute": command}
	if arguments != nil {
		m["arguments"] = arguments
	}
	check(q.t, q.in.Encode(m))
	for {
		var r map[string]any // a greeting and events come in between
		check(q.t, q.out.Decode(&r))
		if e, ok := r["error"]; ok {
			q.t.Fatalf("%s: %v", command, e)
		}
		if _, ok := r["return"]; ok {
			return
		}
	}
}

func (q *qmp) screen() []byte {
	q.t.Helper()
	f := filepath.Join(q.t.TempDir(), "screen.ppm")
	q.do("screendump", map[string]any{"filename": f})
	b, err := os.ReadFile(f)
	check(q.t, err)
	return b
}

func differing(a, b []byte) (n int) {
	if len(a) != len(b) {
		return max(len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			n++
		}
	}
	return n
}
