package logs

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPatternsAreLimited(t *testing.T) {
	for _, s := range []string{"(.*a.*){900}x", strings.Repeat("(.*a.*){50}", 40)} {
		if _, err := Pattern(s); !errors.Is(err, ErrPattern) {
			t.Errorf("%.20s: %v", s, err)
		}
	}
	for _, s := range []string{`bgp .*(down|up)`, `^\d{1,3}(\.\d{1,3}){3}$`, "[[:alpha:]]+ äö"} {
		if _, err := Pattern(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// Searches do not hold up those who log.
func TestSearchDoesNotBlock(t *testing.T) {
	b := NewBuffer(1 << 20)
	for range 500 {
		b.Append(Entry{Time: time.Now(), Message: strings.Repeat("a", 2000)})
	}
	re, err := Pattern("(.*a.*){60}x")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { b.Last(t.Context(), Filter{Level: Debug, Match: re}, 1); close(done) }()
	time.Sleep(20 * time.Millisecond)
	begin := time.Now()
	b.Append(Entry{Message: "x"})
	took := time.Since(begin)
	select {
	case <-done:
		t.Skip("the search was too fast to tell")
	default:
	}
	if took > 100*time.Millisecond {
		t.Errorf("waited %v", took)
	}
	<-done
}

func TestSearchOverManyBatches(t *testing.T) {
	b := NewBuffer(1 << 20)
	for i := range 3*searchBatch + 7 {
		m := "hay"
		if i%searchBatch == 5 {
			m = "needle"
		}
		b.Append(Entry{Time: time.Now(), Message: m})
	}
	re, _ := Pattern("NEEDLE")
	f := Filter{Level: Debug, Match: re}
	if got, _ := b.Last(t.Context(), f, 99); len(got) != 4 || got[0].Seq != 6 || got[3].Seq != 3*searchBatch+6 {
		t.Errorf("%+v", got)
	}
	got, pos, _, err := b.Next(t.Context(), f, 1, 99)
	if err != nil || len(got) != 4 || pos != 3*searchBatch+8 {
		t.Errorf("%d until %d, %v", len(got), pos, err)
	}
	if got, _, _, _ := b.Next(t.Context(), f, 1, 2); len(got) != 2 || got[1].Seq != searchBatch+6 {
		t.Errorf("%+v", got)
	}
}
