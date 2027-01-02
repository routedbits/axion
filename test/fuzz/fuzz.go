// Package fuzz helps tests with random input.
package fuzz

import (
	"runtime/debug"
	"testing"
	"time"
)

// limit is far more than any parser needs for one input, also on a busy machine.
const limit = 10 * time.Second

// Limit ends the process if an input keeps a parser busy for too long. Every function
// that is given to Fuzz calls it first: Go has no such limit, and a test that hangs in a
// loop until its time is up passes. This way, Go notices and keeps the input.
func Limit(t *testing.T) {
	timer := time.AfterFunc(limit, func() {
		debug.SetTraceback("all") // the loop is in another goroutine
		panic("fuzz: one input takes longer than " + limit.String())
	})
	t.Cleanup(func() { timer.Stop() })
}
