package schema

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Type validates a value and returns its canonical spelling.
type Type interface {
	Parse(s string) (string, error)
	// Hint is shown by interactive help, e.g. "<0..65535>".
	Hint() string
}

// Enumerated types can list their values for completion.
type Enumerated interface{ Values() []string }

// Pointer is a type whose values name something elsewhere in the configuration, in a way
// that Node.Ref cannot express. It does not have to exist.
type Pointer interface {
	Type
	// Target returns the path of what a value names, or nil.
	Target(value string) []string
	// Retarget returns the value for another path of the same kind.
	Retarget(value string, path []string) string
}

type pointer struct {
	Type
	target   func(string) []string
	retarget func(string, []string) string
}

func (p pointer) Target(v string) []string                { return p.target(v) }
func (p pointer) Retarget(v string, path []string) string { return p.retarget(v, path) }

// Pointing makes a Pointer.
func Pointing(t Type, target func(value string) []string, retarget func(value string, path []string) string) Type {
	return pointer{t, target, retarget}
}

type funcType struct {
	hint  string
	parse func(string) (string, error)
}

func (t funcType) Parse(s string) (string, error) { return t.parse(s) }
func (t funcType) Hint() string                   { return t.hint }

// Func makes a Type from a function.
func Func(hint string, parse func(string) (string, error)) Type { return funcType{hint, parse} }

type enum []string

// Enum accepts one of the given words.
func Enum(values ...string) Type { return enum(values) }

func (e enum) Parse(s string) (string, error) {
	for _, v := range e {
		if s == v {
			return s, nil
		}
	}
	return "", fmt.Errorf("%q is not one of: %s", s, strings.Join(e, ", "))
}
func (e enum) Hint() string     { return "<" + strings.Join(e, "|") + ">" }
func (e enum) Values() []string { return e }

// Bandwidth is a number of bits per second with an optional unit, such as 500m.
var Bandwidth = Func("<bits per second, such as 500m or 1g>", func(s string) (string, error) {
	n, err := BitsPerSecond(s)
	if err != nil {
		return "", err
	}
	for _, u := range []struct {
		name string
		size uint64
	}{{"g", 1e9}, {"m", 1e6}, {"k", 1e3}} {
		if n%u.size == 0 {
			return strconv.FormatUint(n/u.size, 10) + u.name, nil
		}
	}
	return strconv.FormatUint(n, 10), nil
})

// BitsPerSecond returns the value of a Bandwidth.
func BitsPerSecond(s string) (uint64, error) {
	units := map[byte]float64{'k': 1e3, 'm': 1e6, 'g': 1e9}
	number, unit := s, 1.0
	if s != "" && units[s[len(s)-1]] > 0 {
		number, unit = s[:len(s)-1], units[s[len(s)-1]]
	}
	n, err := strconv.ParseFloat(number, 64)
	if err != nil || strings.ContainsAny(number, "eExXpPnN_+-") {
		return 0, fmt.Errorf("%q is not a bandwidth such as 500m", s)
	}
	n = math.Round(n * unit)
	if n < 64e3 || n > 1e12 {
		return 0, fmt.Errorf("bandwidth %s is not from 64k to 1000g", s)
	}
	return uint64(n), nil
}

// Uint accepts a decimal integer in [lo, hi].
func Uint(lo, hi uint64) Type {
	return Func(fmt.Sprintf("<%d..%d>", lo, hi), func(s string) (string, error) {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil || v < lo || v > hi {
			return "", fmt.Errorf("%q is not a number from %d to %d", s, lo, hi)
		}
		return strconv.FormatUint(v, 10), nil
	})
}

// Match accepts strings that match an anchored pattern.
func Match(hint, pattern string) Type {
	re := regexp.MustCompile(`^(?:` + pattern + `)$`)
	return Func(hint, func(s string) (string, error) {
		if !re.MatchString(s) {
			return "", fmt.Errorf("%q is not a valid %s", s, strings.Trim(hint, "<>"))
		}
		return s, nil
	})
}

var (
	// Name is an identifier chosen by the user. It is safe to embed in the
	// configuration of other programs.
	Name = Match("<name>", `[A-Za-z][A-Za-z0-9_.-]{0,62}`)

	// Text is free-form single-line text.
	Text = Func("<text>", func(s string) (string, error) {
		if len(s) > 255 {
			return "", errors.New("text is longer than 255 bytes")
		}
		for _, r := range s {
			if r < ' ' || r == 0x7f {
				return "", errors.New("text contains control characters")
			}
		}
		return s, nil
	})

	// Lines is free-form text with several lines.
	Lines = Func("<text>", func(s string) (string, error) {
		if len(s) > 4096 {
			return "", errors.New("text is longer than 4096 bytes")
		}
		for _, r := range s {
			if r < ' ' && r != '\n' || r == 0x7f {
				return "", errors.New("text contains control characters")
			}
		}
		return s, nil
	})

	// Address is an IPv4 or IPv6 address without zone.
	Address = Func("<address>", func(s string) (string, error) {
		a, err := parseAddr(s)
		if err != nil {
			return "", err
		}
		return a.String(), nil
	})

	// IPv4 is an IPv4 address.
	IPv4 = Func("<ipv4-address>", func(s string) (string, error) {
		a, err := parseAddr(s)
		if err != nil || !a.Is4() {
			return "", fmt.Errorf("%q is not an IPv4 address", s)
		}
		return a.String(), nil
	})

	// InterfaceAddress is a host address with prefix length.
	InterfaceAddress = Func("<address/length>", func(s string) (string, error) {
		p, err := parsePrefix(s)
		if err != nil {
			return "", err
		}
		return p.String(), nil
	})

	// Prefix is a network; host bits must be zero.
	Prefix = Func("<prefix/length>", func(s string) (string, error) {
		p, err := parsePrefix(s)
		if err != nil {
			return "", err
		}
		if m := p.Masked(); m != p {
			return "", fmt.Errorf("%q has host bits set, did you mean %s?", s, m)
		}
		return p.String(), nil
	})

	// Endpoint is address:port or [address]:port.
	Endpoint = Func("<address:port>", func(s string) (string, error) {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
			return "", fmt.Errorf("%q is not an address:port", s)
		}
		return ap.String(), nil
	})

	// Key32 is a base64 encoded 32 byte key, as used by WireGuard.
	Key32 = Func("<base64-key>", func(s string) (string, error) {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(b) != 32 {
			return "", errors.New("not a base64 encoded 32 byte key")
		}
		return s, nil
	})

	// PortRange is a port or low-high.
	PortRange = Func("<port[-port]>", func(s string) (string, error) {
		lo, hi, isRange := strings.Cut(s, "-")
		l, err1 := strconv.ParseUint(lo, 10, 16)
		h, err2 := l, error(nil)
		if isRange {
			h, err2 = strconv.ParseUint(hi, 10, 16)
		}
		if err1 != nil || err2 != nil || l == 0 || h < l {
			return "", fmt.Errorf("%q is not a port or port range", s)
		}
		if l == h {
			return strconv.FormatUint(l, 10), nil
		}
		return fmt.Sprintf("%d-%d", l, h), nil
	})
)

func parseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.Is4In6() {
		return netip.Addr{}, fmt.Errorf("%q is not an IP address", s)
	}
	return a, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q is not an address/length", s)
	}
	return p, nil
}

// Host is the name or the address of a server.
var Host = Func("<name|address>", func(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.String(), nil
	}
	s = strings.ToLower(s)
	if len(s) > 253 || !hostName.MatchString(s) {
		return "", fmt.Errorf("%q is neither a name nor an address", s)
	}
	return s, nil
})

// Domain is the name of a DNS domain, which may have one part only.
var Domain = Func("<domain>", func(s string) (string, error) {
	s = strings.ToLower(s)
	if len(s) > 253 || !hostName.MatchString(s) {
		return "", fmt.Errorf("%q is not a domain, such as example.net", s)
	}
	return s, nil
})

var hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
