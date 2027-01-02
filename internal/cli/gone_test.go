package cli

import (
	"context"
	"strings"
	"testing"
)

// TestGone: a session ends with its connection, whatever the user was doing. Nobody can answer
// questions or see errors any more, so going on would keep a processor busy for good.
func TestGone(t *testing.T) {
	for name, keys := range map[string]string{
		"operational":   "",
		"configuration": "configure\r",
		"changes":       "configure\rset system host-name late\r",
		"lock":          "configure exclusive\rset system host-name late\r",
		"command":       "configure\rrun monitor log\r",
		"typed ahead":   "show version\rmonitor log\r",
		"text":          "configure\rload set\rset system host-name late\rset system ho",
	} {
		for how, canceled := range map[string]bool{"hung up": false, "connection lost": true} {
			t.Run(name+" "+how, func(t *testing.T) {
				term, admin, user := idler(t, "")
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- interact(ctx, user, term, nil, shortMinute) }()
				term.waitFor(t, "@")
				if keys != "" {
					term.press(t, keys)
					lines := strings.Split(strings.TrimSuffix(keys, "\r"), "\r")
					term.waitFor(t, lines[len(lines)-1])
				}
				if canceled {
					cancel()
				}
				_ = term.keys.Close()
				if err := within(t, done); err != nil {
					t.Error(err)
				}
				var b strings.Builder
				admin.Out = &b
				if do(t, admin, "run show system configuration-lock"); !strings.Contains(b.String(), "None.") || strings.Contains(keys, "load") && late(t, admin) {
					t.Errorf("left behind: %s", b.String())
				}
			})
		}
	}
}

// late tells whether the change is in the candidate that all users share.
func late(t *testing.T, admin *Shell) bool {
	t.Helper()
	var b strings.Builder
	admin.Out = &b
	do(t, admin, "show")
	return strings.Contains(b.String(), "late")
}
