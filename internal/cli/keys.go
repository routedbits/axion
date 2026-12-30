package cli

import (
	"bufio"
	"io"
)

const (
	ctrlC     = 0x03
	ctrlD     = 0x04
	eraseLine = 0x15 // Ctrl-U
)

// keys filters terminal input. The line editor would report Ctrl-D and Ctrl-C
// again on every following read. Here, Ctrl-D at the start of a line is a
// single end of file, and Ctrl-C erases the line.
type keys struct {
	in *bufio.Reader
	io.Writer
	typing bool // something was typed on the current line
}

func newKeys(rw io.ReadWriter) *keys { return &keys{in: bufio.NewReader(rw), Writer: rw} }

func (k *keys) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) && (n == 0 || k.in.Buffered() > 0) {
		b, err := k.in.ReadByte()
		if err != nil {
			return n, err
		}
		switch b {
		case ctrlD:
			if k.typing {
				continue
			}
			if n > 0 { // deliver what came before first
				return n, k.in.UnreadByte()
			}
			return 0, io.EOF
		case ctrlC:
			b = eraseLine
		}
		k.typing = b != '\r' && b != '\n' && b != eraseLine
		p[n] = b
		n++
	}
	return n, nil
}
