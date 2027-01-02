package speedtest

import (
	"net/netip"
	"strings"
	"testing"
)

// FuzzRead: the other side of a test can be anybody.
func FuzzRead(f *testing.F) {
	f.Add(`{"event":"interval","data":{"sum":{"start":0,"end":1,"bytes":5,"bits_per_second":40}}}`+"\n"+`{"event":"end","data":{"sum_sent":{"retransmits":1},"sum_received":{"bytes":5}}}`, false)
	f.Add(`{"event":"error","data":"refused"}`, true)
	f.Add(`{"event":"end","data":{}}`, true)
	f.Fuzz(func(t *testing.T, in string, reverse bool) {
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
