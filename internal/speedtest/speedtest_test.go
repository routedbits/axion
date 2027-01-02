package speedtest

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/routedbits/axion/test/fuzz"
)

// FuzzRead: the other side of a test can be anybody.
func FuzzRead(f *testing.F) {
	f.Add(`{"event":"interval","data":{"sum":{"start":0,"end":1,"bytes":5,"bits_per_second":40}}}`+"\n"+`{"event":"end","data":{"sum_sent":{"retransmits":1},"sum_received":{"bytes":5}}}`, false)
	f.Add(`{"event":"error","data":"refused"}`, true)
	f.Add(`{"event":"end","data":{}}`, true)
	f.Fuzz(func(t *testing.T, in string, reverse bool) {
		fuzz.Limit(t)
		_ = Read(strings.NewReader(in), Options{Reverse: reverse}, func(r Result) error {
			if r.Sent == nil && r.Received == nil {
				t.Error("a result without a direction")
			}
			return nil
		})
	})
}

func TestReadRefuses(t *testing.T) {
	for in, want := range map[string]string{
		"":                                   "without a result",
		"Segmentation fault":                 "invalid character",
		`{"event":"error","data":"refused"}`: "refused",
		`{"event":"end","data":{}}`:          "without a result",
		string(Failure(`no "answer"`)):       `no "answer"`,
		`{"event":"end","data":5}`:           "cannot unmarshal",
		strings.Repeat("x", maxLine+1):       "too long",
	} {
		if err := Read(strings.NewReader(in), Options{}, func(Result) error { return nil }); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: %v", in, err)
		}
	}
}

// FuzzReadServer: those who measure can be anybody in the allowed networks.
func FuzzReadServer(f *testing.F) {
	f.Add(`{"event":"start","data":{"connected":[{"remote_host":"::ffff:192.0.2.1"}],"test_start":{"protocol":"UDP"}}}
{"event":"interval","data":{"sum":{"end":1,"bytes":1000,"sender":true},"sum_bidir_reverse":{"end":1,"bytes":500,"sender":false}}}
{"event":"end","data":{}}`)
	f.Add(`{"event":"error","data":"error - too long"}` + "\n" + `{"event":"end","data":{}}`)
	f.Fuzz(func(t *testing.T, in string) {
		fuzz.Limit(t)
		if ReadServer(strings.NewReader(in), func() {}, func(Served) {}) == nil {
			t.Error("the end of a server is not reported")
		}
	})
}

func TestReadServer(t *testing.T) {
	in := `{"event":"start","data":{"connected":[{"remote_host":"::ffff:192.0.2.1"}],"test_start":{"protocol":"UDP"}}}
{"event":"interval","data":{"sum":{"end":3,"bytes":9000,"sender":true,"omitted":true}}}
{"event":"interval","data":{"sum":{"end":1,"bytes":1000,"sender":true},"sum_bidir_reverse":{"end":1,"bytes":500,"sender":false}}}
{"event":"interval","data":{"sum":{"end":2,"bytes":1000,"sender":true},"sum_bidir_reverse":{"end":2,"bytes":500,"sender":false}}}
{"event":"interval","data":{"sum":{"end":2,"bytes":1000,"sender":true},"sum_bidir_reverse":{"end":2,"bytes":500,"sender":false}}}
{"event":"end","data":{}}
{"event":"error","data":"error - too long"}
{"event":"end","data":{}}
`
	var all []Served
	begun := 0
	_ = ReadServer(strings.NewReader(in), func() { begun++ }, func(s Served) { all = append(all, s) })
	if len(all) != 2 || begun != 1 {
		t.Fatalf("%d, %+v", begun, all)
	}
	if s := all[0]; s.From.String() != "192.0.2.1" || !s.UDP || s.Duration != 2 || s.Sent != 8000 || s.Received != 4000 || s.Error != "" {
		t.Errorf("%+v", s)
	}
	if s := all[1]; s.Error != "too long" || s.From.IsValid() || s.Sent != 0 {
		t.Errorf("%+v", s)
	}
}

// TestServerCannotStart: this is an error of the server and not a test of somebody.
func TestServerCannotStart(t *testing.T) {
	err := ReadServer(strings.NewReader(`{"event":"error","data":"error - unable to start listener for connections: Address in use"}
{"event":"end","data":{}}
`), func() {}, func(s Served) { t.Errorf("a test: %+v", s) })
	if err == nil || !strings.Contains(err.Error(), "Address in use") {
		t.Error(err)
	}
}

// TestBitrate: the limit is for all streams together, and that of iperf3 for each.
func TestBitrate(t *testing.T) {
	o := Options{Target: netip.MustParseAddr("192.0.2.1"), Streams: 4, Bitrate: 100_000_000, Instance: "red"}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	if a := strings.Join(o.Args(), " "); !strings.Contains(a, "--bitrate 25000000") || !strings.Contains(a, "--bind-dev vrf-red") {
		t.Error(a)
	}
}
