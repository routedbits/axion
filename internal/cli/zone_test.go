package cli

import (
	"os"
	"testing"
	"time"
)

// TestMain runs all tests in a time zone of its own, so that a time that is not in UTC is seen.
func TestMain(m *testing.M) {
	time.Local = time.FixedZone("test", 5*3600+1800)
	os.Exit(m.Run())
}
