package client

import (
	"bufio"
	"io"
	"strconv"
)

// printable replaces control characters in the texts of JSON by spaces, but
// for tabs and ends of lines. Texts can come from anywhere, such as from BGP
// neighbors or the servers that the router uses, and end on a terminal.
func printable(r io.Reader) io.Reader { return &printableReader{in: bufio.NewReader(r)} }

type printableReader struct {
	in   *bufio.Reader
	rest []byte // of what did not fit
}

func (p *printableReader) Read(b []byte) (n int, err error) {
	for n < len(b) {
		if len(p.rest) == 0 {
			if n > 0 && p.in.Buffered() == 0 {
				return n, nil // do not wait for more
			}
			if p.rest, err = p.next(); len(p.rest) == 0 {
				return n, err
			}
		}
		c := copy(b[n:], p.rest)
		n, p.rest = n+c, p.rest[c:]
	}
	return n, nil
}

// next returns the next byte, or a character that needs several.
func (p *printableReader) next() ([]byte, error) {
	c, err := p.in.ReadByte()
	if err != nil {
		return nil, err
	}
	switch c {
	case 0xc2: // U+0080 to U+00BF
		d, err := p.in.ReadByte()
		if err != nil {
			return []byte{c}, nil // the error comes again
		}
		if d < 0xa0 {
			return []byte{' '}, nil
		}
		return []byte{c, d}, nil
	case 0x7f:
		return []byte{' '}, nil
	case '\\':
	default:
		return []byte{c}, nil
	}
	d, err := p.in.ReadByte()
	if err != nil {
		return []byte{c}, nil
	}
	switch d {
	case 'b', 'f', 'r':
		return []byte{' '}, nil
	case 'u':
		hex, _ := p.in.Peek(4)
		if v, err := strconv.ParseUint(string(hex), 16, 16); err == nil && len(hex) == 4 && (v < ' ' && v != '\t' && v != '\n' || v >= 0x7f && v < 0xa0) {
			_, _ = p.in.Discard(4)
			return []byte{' '}, nil
		}
	}
	return []byte{c, d}, nil
}
