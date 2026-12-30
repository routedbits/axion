package dhcp

import (
	"fmt"
	"testing"
)

func TestTail(t *testing.T) {
	var out tail
	for i := range 1000 {
		_, _ = fmt.Fprintf(&out, "sending discover %d\n", i)
	}
	if len(out) > maxTail || lastLine(string(out)) != "sending discover 999" {
		t.Errorf("%d bytes: %s", len(out), out)
	}
}
