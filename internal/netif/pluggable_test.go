package netif

import (
	"bytes"
	"encoding/binary"
	"math"
	"reflect"
	"testing"
)

func put(m []byte, at int, values ...int) {
	for i, v := range values {
		binary.BigEndian.PutUint16(m[at+2*i:], uint16(v))
	}
}

// sfp builds the memory of a typical 10GBASE-LR module.
func sfp() []byte {
	m := make([]byte, 512)
	copy(m[20:], "ACME OPTICS     ")
	copy(m[40:], "SFP-10G-LR      ")
	copy(m[68:], "ABC123          ")
	put(m, 60, 1310)
	m[92] = 0x68 // diagnostics, internally calibrated
	d := m[256:]
	put(d, 0, 75<<8, -5*256, 70<<8, 0)             // temperature
	put(d, 8, 36000, 30000, 35000, 31000)          // voltage
	put(d, 16, 40000, 5000, 35000, 7500)           // bias
	put(d, 24, 22387, 1202, 14125, 1905)           // transmitted
	put(d, 32, 22387, 144, 11220, 363)             // received
	put(d, 96, 30<<8+128, 33000, 17500, 5012, 100) // now
	return m
}

func TestSFP(t *testing.T) {
	o, err := decodeModule(layout8472, sfp())
	if err != nil {
		t.Fatal(err)
	}
	if o.Vendor != "ACME OPTICS" || o.Part != "SFP-10G-LR" || o.Serial != "ABC123" || o.Wavelength != 1310 {
		t.Errorf("identity %+v", o)
	}
	l := o.Lanes[0]
	if o.Temperature.Value != 30.5 || o.Voltage.Value != 3.3 || l.Bias.Value != 35 || l.TxPower.Value != -3 || l.RxPower.Value != -20 {
		t.Errorf("temperature %v, voltage %v, lane %+v", o.Temperature, o.Voltage, l)
	}
	if got := *o.Temperature.Limits; got != (Limits{-5, 0, 70, 75}) {
		t.Errorf("limits %+v", got)
	}
	if o.Temperature.State() != "ok" || l.RxPower.State() != "alarm" {
		t.Errorf("states %s, %s", o.Temperature.State(), l.RxPower.State())
	}
	if (Reading{Value: 72, Limits: o.Temperature.Limits}).State() != "warning" {
		t.Error("72 degrees must be a warning")
	}
}

func TestSFPExternalCalibration(t *testing.T) {
	m := sfp()
	m[92] = 0x58
	d := m[256:]
	binary.BigEndian.PutUint32(d[56+4*3:], math.Float32bits(2)) // linear
	binary.BigEndian.PutUint32(d[56+4*4:], math.Float32bits(100))
	put(d, 76, 512, 0, 256, 0, 256, 256, 256, 10) // slopes and offsets: bias, power, temperature, voltage
	o, _ := decodeModule(layout8472, m)
	l := o.Lanes[0]
	if o.Temperature.Value != 31.5 || o.Voltage.Value != 3.301 || l.Bias.Value != 70 || l.TxPower.Value != -3 || l.RxPower.Value != round(dBm(300), 2) {
		t.Errorf("temperature %v, voltage %v, lane %+v", o.Temperature.Value, o.Voltage.Value, l)
	}
}

func TestModulesWithoutDiagnostics(t *testing.T) {
	m := sfp()
	m[92] = 0
	if o, err := decodeModule(layout8472, m); err != nil || o.Temperature != nil || len(o.Lanes) > 0 {
		t.Errorf("%+v, %v", o, err)
	}
	if o, err := decodeModule(layout8079, m[:256]); err != nil || o.Vendor != "ACME OPTICS" {
		t.Errorf("%+v, %v", o, err)
	}
	for _, bad := range []struct {
		layout uint32
		size   int
	}{{layout8472, 10}, {layout8636, 128}, {99, 512}} {
		if _, err := decodeModule(bad.layout, make([]byte, bad.size)); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestQSFP(t *testing.T) {
	m := make([]byte, 640)
	m[0] = 0x11
	copy(m[148:], "ACME            ")
	copy(m[168:], "QSFP28-LR4      ")
	copy(m[196:], "Q1              ")
	put(m, 186, 1310*20)
	put(m, 22, 40<<8)
	put(m, 26, 33000)
	put(m, 34, 10000, 5012, 0, 1000)     // received
	put(m, 42, 20000, 20000, 20000, 0)   // bias
	put(m, 50, 10000, 10000, 10000, 100) // transmitted
	put(m[512:], 0, 80<<8, 0, 70<<8, 0)
	put(m[512:], 48, 20000, 100, 15000, 200)
	o, err := decodeModule(layout8636, m)
	if err != nil {
		t.Fatal(err)
	}
	if o.Type != "QSFP28" || o.Part != "QSFP28-LR4" || o.Wavelength != 1310 || o.Temperature.Value != 40 || len(o.Lanes) != 4 {
		t.Errorf("%+v", o)
	}
	if l := o.Lanes; l[0].RxPower.Value != 0 || l[1].RxPower.Value != -3 || l[2].RxPower.Value != noLight || l[2].RxPower.State() != "alarm" || l[0].Bias.Value != 40 || l[3].TxPower.Value != -20 {
		t.Errorf("lanes %+v", l)
	}
	if o, _ := decodeModule(layout8636, m[:256]); o.Temperature.Limits != nil {
		t.Error("a flat module has no limits")
	}
	m[147] = 0xa0
	if o, _ := decodeModule(layout8636, m); o.Temperature != nil {
		t.Error("a copper cable has no readings")
	}
}

// Every byte takes a while to read, so only what is decoded may be read. The
// memory is full of noise, so that a byte which is missed changes the result.
func TestModuleMemory(t *testing.T) {
	noise := func(size int) []byte {
		m := make([]byte, size)
		for i := range m {
			m[i] = byte(i*37 + 11)
		}
		return m
	}
	sfpWith := func(diagnostics byte) []byte {
		m := noise(sizeWithDiagnostics)
		m[92] = diagnostics
		for i := range 5 {
			binary.BigEndian.PutUint32(m[256+56+4*i:], math.Float32bits(float32(i)))
		}
		return m
	}
	qsfpWith := func(technology byte) []byte {
		m := noise(qsfpSize)
		m[147] = technology << 4
		return m
	}
	for name, tc := range map[string]struct {
		layout uint32
		memory []byte
		bytes  int
		again  int
	}{
		"SFP":                       {layout8472, sfpWith(sfpDiagnostics), 102, 26},
		"SFP, external calibration": {layout8472, sfpWith(sfpDiagnostics | sfpExternal), 138, 26},
		"SFP without diagnostics":   {layout8472, sfpWith(0), 52, 16},
		"SFP of 256 bytes":          {layout8079, sfpWith(0)[:256], 52, 16},
		"QSFP":                      {layout8636, qsfpWith(0), 120, 44},
		"QSFP, copper":              {layout8636, qsfpWith(0x0a), 80, 16},
	} {
		read := 0
		got, err := moduleMemory(tc.layout, uint32(len(tc.memory)), nil, func(offset uint32, into []byte) error {
			read += copy(into, tc.memory[offset:])
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if read != tc.bytes {
			t.Errorf("%s: read %d bytes, want %d", name, read, tc.bytes)
		}
		want, err := decodeModule(tc.layout, tc.memory)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if o, err := decodeModule(tc.layout, got); err != nil || !reflect.DeepEqual(o, want) {
			t.Errorf("%s: %+v, %v, want %+v", name, o, err, want)
		}

		// The second time, only the readings and the serial number.
		again := bytes.Clone(tc.memory)
		readings := map[bool]int{true: 352, false: 34}[tc.layout == layout8079 || tc.layout == layout8472]
		if readings < len(again) {
			again[readings]++
		}
		read = 0
		got2, err := moduleMemory(tc.layout, uint32(len(again)), got, func(offset uint32, into []byte) error {
			read += copy(into, again[offset:])
			return nil
		})
		if err != nil || read != tc.again {
			t.Errorf("%s again: read %d bytes, want %d, %v", name, read, tc.again, err)
		}
		want, _ = decodeModule(tc.layout, again)
		if o, _ := decodeModule(tc.layout, got2); !reflect.DeepEqual(o, want) {
			t.Errorf("%s again: %+v, want %+v", name, o, want)
		}
		// Another module of the same kind.
		again[map[bool]int{true: 84, false: 212}[readings == 352]-1]++
		again[map[bool]int{true: 20, false: 148}[readings == 352]] = 'X'
		got2, _ = moduleMemory(tc.layout, uint32(len(again)), got, func(offset uint32, into []byte) error {
			copy(into, again[offset:])
			return nil
		})
		want, _ = decodeModule(tc.layout, again)
		if o, _ := decodeModule(tc.layout, got2); !reflect.DeepEqual(o, want) {
			t.Errorf("%s swapped: %+v, want %+v", name, o, want)
		}
	}
}
