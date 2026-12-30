package dhcp

import "time"

// SetRetry changes the pause before a client is started again.
func SetRetry(d time.Duration) (restore func()) {
	old := retry
	retry = d
	return func() { retry = old }
}
