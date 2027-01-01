package dns

import (
	"os/exec"
	"testing"
)

func needsKnot(t testing.TB) {
	t.Helper()
	if _, err := exec.LookPath("knotd"); err != nil {
		t.Skip("needs Knot")
	}
}
