package api

import "time"

// SetRevokeInterval changes how often the rights of open streams are checked.
func SetRevokeInterval(d time.Duration) (restore func()) {
	old := revokeInterval
	revokeInterval = d
	return func() { revokeInterval = old }
}
