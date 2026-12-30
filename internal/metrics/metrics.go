// Package metrics describes the state of the router as Prometheus metrics.
package metrics

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Types of metrics.
const (
	Counter = "counter"
	Gauge   = "gauge"
)

// Label is a name and its value.
type Label struct{ Name, Value string }

// Sample is one value of a family.
type Sample struct {
	Labels []Label
	Value  float64
}

// Family is a metric with all its samples.
type Family struct {
	Name, Type, Help string
	Samples          []Sample
}

// Set is a collection of metrics at one point in time.
type Set struct{ Families []*Family }

// Add adds a sample. labels alternates between names and values; labels
// without value are left out.
func (s *Set) Add(name, kind, help string, value float64, labels ...string) {
	i := slices.IndexFunc(s.Families, func(f *Family) bool { return f.Name == name })
	if i < 0 {
		i = len(s.Families)
		s.Families = append(s.Families, &Family{Name: name, Type: kind, Help: help})
	}
	var l []Label
	for j := 0; j < len(labels); j += 2 {
		if labels[j+1] != "" {
			l = append(l, Label{labels[j], labels[j+1]})
		}
	}
	s.Families[i].Samples = append(s.Families[i].Samples, Sample{l, value})
}

var escape = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)

// WriteText writes the text format that Prometheus scrapes.
func (s *Set) WriteText(out io.Writer) error {
	w := bufio.NewWriter(out)
	for _, f := range s.Families {
		_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", f.Name, f.Help, f.Name, f.Type) // Flush reports errors
		for _, x := range f.Samples {
			_, _ = w.WriteString(f.Name)
			for i, l := range x.Labels {
				sep := ","
				if i == 0 {
					sep = "{"
				}
				_, _ = fmt.Fprintf(w, `%s%s="%s"`, sep, l.Name, escape.Replace(l.Value))
			}
			if len(x.Labels) > 0 {
				_ = w.WriteByte('}')
			}
			_, _ = w.WriteString(" " + strconv.FormatFloat(x.Value, 'g', -1, 64) + "\n")
		}
	}
	return w.Flush()
}

// RemoteWrite encodes the set as a WriteRequest of the Prometheus remote write
// protocol, version 1. The extra labels are added to every sample.
//
//	message WriteRequest { repeated TimeSeries timeseries = 1; }
//	message TimeSeries   { repeated Label labels = 1; repeated Sample samples = 2; }
//	message Label        { string name = 1; string value = 2; }
//	message Sample       { double value = 1; int64 timestamp = 2; }
func (s *Set) RemoteWrite(at time.Time, extra []Label) []byte {
	var out []byte
	for _, f := range s.Families {
		for _, x := range f.Samples {
			labels := slices.Concat([]Label{{"__name__", f.Name}}, x.Labels)
			for _, e := range extra {
				if !slices.ContainsFunc(labels, func(l Label) bool { return l.Name == e.Name }) {
					labels = append(labels, e)
				}
			}
			// The protocol demands sorted labels.
			slices.SortFunc(labels, func(a, b Label) int { return strings.Compare(a.Name, b.Name) })
			var series []byte
			for _, l := range labels {
				series = field(series, 1, field(field(nil, 1, []byte(l.Name)), 2, []byte(l.Value)))
			}
			sample := binary.LittleEndian.AppendUint64([]byte{1<<3 | 1}, math.Float64bits(x.Value))
			sample = binary.AppendUvarint(append(sample, 2<<3), uint64(at.UnixMilli())) //nolint:gosec // after 1970
			out = field(out, 1, field(series, 2, sample))
		}
	}
	return out
}

// field appends a length-delimited protobuf field.
func field(b []byte, number byte, content []byte) []byte {
	b = binary.AppendUvarint(append(b, number<<3|2), uint64(len(content)))
	return append(b, content...)
}
