package dns

import (
	"os/exec"
	"testing"
	"time"
)

// SetLoadTime changes it for a test.
func SetLoadTime(t *testing.T, d time.Duration) {
	old := loadTime
	loadTime = d
	t.Cleanup(func() { loadTime = old })
}

// Memory is the estimate for a server with the same contents for all zones, in MiB.
func Memory(t *testing.T, s Server, text string) int {
	sizes := map[string]size{}
	for _, z := range s.Zones {
		n, err := check(z.Name, text)
		if err != nil {
			t.Fatal(err)
		}
		sizes[z.Name] = n
	}
	return s.memory(sizes)
}

func needsKnot(t testing.TB) {
	t.Helper()
	if _, err := exec.LookPath("knotd"); err != nil {
		t.Skip("needs Knot")
	}
}
