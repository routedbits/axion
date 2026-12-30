package netif

import (
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"math"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Pluggable is the state of a module in a network card.
type Pluggable struct {
	Interface  string  `json:"interface"`
	Type       string  `json:"type"`
	Vendor     string  `json:"vendor"`
	Part       string  `json:"part"`
	Serial     string  `json:"serial"`
	Wavelength float64 `json:"wavelength_nm,omitempty"`
	// The rest is only known if the module has diagnostics.
	Temperature *Reading `json:"temperature_celsius,omitempty"`
	Voltage     *Reading `json:"voltage,omitempty"`
	Lanes       []Lane   `json:"lanes,omitempty"`
}

// Lane is one laser and its receiver.
type Lane struct {
	Bias    Reading `json:"bias_ma"`
	TxPower Reading `json:"tx_power_dbm"`
	RxPower Reading `json:"rx_power_dbm"`
}

// Reading is a measured value with the limits that the vendor gives.
type Reading struct {
	Value  float64 `json:"value"`
	Limits *Limits `json:"limits,omitempty"`
}

// Limits of a reading.
type Limits struct {
	LowAlarm    float64 `json:"low_alarm"`
	LowWarning  float64 `json:"low_warning"`
	HighWarning float64 `json:"high_warning"`
	HighAlarm   float64 `json:"high_alarm"`
}

// All returns the limits by name, from the lowest to the highest.
func (l Limits) All() iter.Seq2[string, float64] {
	return func(yield func(string, float64) bool) {
		_ = yield("low_alarm", l.LowAlarm) && yield("low_warning", l.LowWarning) &&
			yield("high_warning", l.HighWarning) && yield("high_alarm", l.HighAlarm)
	}
}

// State is "ok", "warning" or "alarm".
func (r Reading) State() string {
	switch l := r.Limits; {
	case l == nil:
	case r.Value < l.LowAlarm || r.Value > l.HighAlarm:
		return "alarm"
	case r.Value < l.LowWarning || r.Value > l.HighWarning:
		return "warning"
	}
	return "ok"
}

// Layouts of the memory of modules, as the kernel numbers them.
const (
	layout8079 = 1
	layout8472 = 2
	layout8636 = 3
	layout8436 = 4

	sizeWithDiagnostics = 512 // SFP: two pages of 256 bytes
	qsfpLimits          = 512 // QSFP: page 3 follows pages 0 (256 bytes), 1 and 2
	qsfpSize            = 640

	noLight = -40.0 // dBm, for zero power
)

var errModule = errors.New("the memory of the module is not readable")

func ioctl(name string, data unsafe.Pointer) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	var req struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte
	}
	copy(req.name[:unix.IFNAMSIZ-1], name)
	req.data = data
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&req)))
	runtime.KeepAlive(data)
	if errno != 0 {
		return errno
	}
	return nil
}

// Pluggables lists the modules of all network cards that have some.
func (k Kernel) Pluggables() ([]Pluggable, error) {
	links, err := k.Links()
	if err != nil {
		return nil, err
	}
	out := []Pluggable{}
	for _, l := range links {
		if l.Hardware == nil {
			continue
		}
		layout, memory, err := readModule(l.Name)
		if err != nil {
			continue // copper, an empty cage or a virtual card
		}
		o, err := decodeModule(layout, memory)
		if err != nil {
			continue
		}
		o.Interface = l.Name
		out = append(out, *o)
	}
	return out, nil
}

func readModule(name string) (layout uint32, memory []byte, err error) {
	info := struct {
		cmd, layout, size uint32
		_                 [8]uint32
	}{cmd: unix.ETHTOOL_GMODULEINFO}
	if err := ioctl(name, unsafe.Pointer(&info)); err != nil {
		return 0, nil, err
	}
	var req struct {
		cmd, magic, offset, size uint32
		data                     [1024]byte
	}
	req.cmd, req.size = unix.ETHTOOL_GMODULEEEPROM, min(info.size, uint32(len(req.data)))
	if err := ioctl(name, unsafe.Pointer(&req)); err != nil {
		return 0, nil, err
	}
	return info.layout, req.data[:req.size], nil
}

func decodeModule(layout uint32, m []byte) (*Pluggable, error) {
	switch {
	case (layout == layout8079 || layout == layout8472) && len(m) >= 128:
		return decodeSFP(m), nil
	case (layout == layout8636 || layout == layout8436) && len(m) >= 256:
		return decodeQSFP(m), nil
	}
	return nil, errModule
}

func ascii(b []byte) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, string(b)))
}

func u16(m []byte, at int) float64 { return float64(binary.BigEndian.Uint16(m[at:])) }
func s16(m []byte, at int) float64 { return float64(int16(binary.BigEndian.Uint16(m[at:]))) }

// dBm converts from units of 0.1 microwatts.
func dBm(v float64) float64 {
	if v < 1 {
		return noLight
	}
	return 10 * math.Log10(v/10000)
}

// limits reads high alarm, low alarm, high warning and low warning.
func limits(m []byte, at int, convert func(m []byte, at int) float64) *Limits {
	return &Limits{HighAlarm: convert(m, at), LowAlarm: convert(m, at+2), HighWarning: convert(m, at+4), LowWarning: convert(m, at+6)}
}

func round(v float64, digits int) float64 {
	p := math.Pow10(digits)
	return math.Round(v*p) / p
}

// decodeSFP reads SFF-8472.
func decodeSFP(m []byte) *Pluggable {
	o := &Pluggable{Type: "SFP", Vendor: ascii(m[20:36]), Part: ascii(m[40:56]), Serial: ascii(m[68:84])}
	if copper := m[8]&0x0c != 0; !copper {
		o.Wavelength = u16(m, 60)
	}
	const available, external = 1 << 6, 1 << 4
	if len(m) < sizeWithDiagnostics || m[92]&available == 0 {
		return o
	}
	d := m[256:]
	linear := func(slope, offset int) func(float64) float64 {
		if m[92]&external == 0 {
			return func(v float64) float64 { return v }
		}
		return func(v float64) float64 { return v*u16(d, slope)/256 + s16(d, offset) }
	}
	rx := func(v float64) float64 { return v }
	if m[92]&external != 0 {
		rx = func(v float64) float64 { // a polynomial, highest power first
			sum := 0.0
			for i := range 5 {
				sum = sum*v + float64(math.Float32frombits(binary.BigEndian.Uint32(d[56+4*i:])))
			}
			return sum
		}
	}
	temperature := func(raw func([]byte, int) float64, f func(float64) float64) func([]byte, int) float64 {
		return func(m []byte, at int) float64 { return round(f(raw(m, at))/256, 1) }
	}(s16, linear(84, 86))
	scaled := func(f func(float64) float64, unit float64, digits int) func([]byte, int) float64 {
		return func(m []byte, at int) float64 { return round(f(u16(m, at))*unit, digits) }
	}
	power := func(f func(float64) float64) func([]byte, int) float64 {
		return func(m []byte, at int) float64 { return round(dBm(f(u16(m, at))), 2) }
	}
	voltage, bias := scaled(linear(88, 90), 1e-4, 3), scaled(linear(76, 78), 2e-3, 2)
	tx, rxPower := power(linear(80, 82)), power(rx)
	o.Temperature = &Reading{temperature(d, 96), limits(d, 0, temperature)}
	o.Voltage = &Reading{voltage(d, 98), limits(d, 8, voltage)}
	o.Lanes = []Lane{{
		Bias:    Reading{bias(d, 100), limits(d, 16, bias)},
		TxPower: Reading{tx(d, 102), limits(d, 24, tx)},
		RxPower: Reading{rxPower(d, 104), limits(d, 32, rxPower)},
	}}
	return o
}

// decodeQSFP reads SFF-8636.
func decodeQSFP(m []byte) *Pluggable {
	o := &Pluggable{Type: "QSFP", Vendor: ascii(m[148:164]), Part: ascii(m[168:184]), Serial: ascii(m[196:212])}
	switch m[0] {
	case 0x0d:
		o.Type = "QSFP+"
	case 0x11:
		o.Type = "QSFP28"
	}
	if technology := m[147] >> 4; technology >= 0x0a {
		return o // a copper cable has nothing to measure
	}
	o.Wavelength = u16(m, 186) / 20
	temperature := func(m []byte, at int) float64 { return round(s16(m, at)/256, 1) }
	voltage := func(m []byte, at int) float64 { return round(u16(m, at)*1e-4, 3) }
	bias := func(m []byte, at int) float64 { return round(u16(m, at)*2e-3, 2) }
	power := func(m []byte, at int) float64 { return round(dBm(u16(m, at)), 2) }
	limit := func(at int, convert func([]byte, int) float64) *Limits {
		if len(m) < qsfpSize {
			return nil
		}
		return limits(m[qsfpLimits:], at, convert)
	}
	o.Temperature = &Reading{temperature(m, 22), limit(0, temperature)}
	o.Voltage = &Reading{voltage(m, 26), limit(16, voltage)}
	for i := range 4 {
		o.Lanes = append(o.Lanes, Lane{
			RxPower: Reading{power(m, 34+2*i), limit(48, power)},
			Bias:    Reading{bias(m, 42+2*i), limit(56, bias)},
			TxPower: Reading{power(m, 50+2*i), limit(64, power)},
		})
	}
	return o
}

// String is for messages.
func (o Pluggable) String() string { return fmt.Sprintf("%s %s %s", o.Type, o.Vendor, o.Part) }
