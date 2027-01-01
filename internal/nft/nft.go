// Package nft runs the nft program.
package nft

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

// Run runs nft with the given input.
type Run func(ctx context.Context, stdin string, args ...string) ([]byte, error)

// Exec is the Run for the running system.
func Exec(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Table is a ruleset that is replaced as a whole.
type Table struct {
	Run  Run
	Name string // with the family, such as "inet axion"
	// Keep leaves what is in sets and counters when the rules are replaced.
	Keep bool
	// active is what is loaded. Loading resets counters, so an unchanged
	// ruleset is left alone. Only the engine touches it, which serializes calls.
	active string
	loaded atomic.Bool // for requests, which come at any time
}

// Render makes one transaction of the content of the table.
func (t *Table) Render(content string) string {
	return t.render(content, t.Keep)
}

func (t *Table) render(content string, keep bool) string {
	// Declaring the table first makes the next command succeed on a fresh system.
	return fmt.Sprintf("table %s\n%s table %s\ntable %s {\n%s}\n", t.Name, map[bool]string{true: "flush", false: "delete"}[keep], t.Name, t.Name, content)
}

// run passes the content to nft. An earlier version may have left sets of another form, which
// cannot be kept.
func (t *Table) run(ctx context.Context, content string, args ...string) error {
	_, err := t.Run(ctx, t.Render(content), args...)
	if err != nil && t.Keep {
		_, err = t.Run(ctx, t.render(content, false), args...)
	}
	return err
}

// Check is a dry run of Load.
func (t *Table) Check(ctx context.Context, content string) error {
	return t.run(ctx, content, "-c", "-f", "-")
}

// Load replaces the content of the table.
func (t *Table) Load(ctx context.Context, content string) error {
	rules := t.Render(content)
	if rules == t.active {
		return nil
	}
	t.active = "" // unknown, should loading fail
	t.loaded.Store(false)
	if err := t.run(ctx, content, "-f", "-"); err != nil {
		return err
	}
	t.active = rules
	t.loaded.Store(true)
	return nil
}

// Remove deletes the table, also one that an earlier process has left behind.
func (t *Table) Remove(ctx context.Context) error {
	const removed = "-"
	if t.active == removed {
		return nil
	}
	_, err := t.Run(ctx, fmt.Sprintf("table %s\ndelete table %s\n", t.Name, t.Name), "-f", "-")
	if err == nil {
		t.active = removed
		t.loaded.Store(false)
	}
	return err
}

// Loaded tells whether Load has succeeded since the last Remove.
func (t *Table) Loaded() bool { return t.loaded.Load() }

// List returns the table as the kernel has it.
func (t *Table) List(ctx context.Context) (string, error) {
	out, err := t.Run(ctx, "", append([]string{"list", "table"}, strings.Fields(t.Name)...)...)
	return string(out), err
}

// Counter is a named counter.
type Counter struct {
	Table   string `json:"table"`
	Name    string `json:"name"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// Counters reads the counters of the table.
func (t *Table) Counters(ctx context.Context) ([]Counter, error) {
	raw, err := t.Run(ctx, "", "-j", "list", "counters")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []struct {
			Counter *Counter `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("nft: unexpected output: %w", err)
	}
	_, table, _ := strings.Cut(t.Name, " ")
	var out []Counter
	for _, e := range doc.Nftables {
		if e.Counter != nil && e.Counter.Table == table {
			out = append(out, *e.Counter)
		}
	}
	return out, nil
}

// Set writes an anonymous set.
func Set(v []string) string { return "{ " + strings.Join(v, ", ") + " }" }

// Prefixes writes a set of prefixes, which must not overlap.
func Prefixes(in []netip.Prefix) string {
	out := make([]string, len(in))
	for i, p := range in {
		out[i] = p.String()
	}
	return Set(out)
}

// Ports writes a set of ports and ranges such as "80-90". It joins those that
// overlap, which nft refuses.
func Ports(in []string) string {
	type span struct{ lo, hi int }
	spans := make([]span, 0, len(in))
	for _, s := range in {
		lo, hi, isRange := strings.Cut(s, "-")
		l, _ := strconv.Atoi(lo) // validated by the schema
		h := l
		if isRange {
			h, _ = strconv.Atoi(hi)
		}
		spans = append(spans, span{l, h})
	}
	slices.SortFunc(spans, func(a, b span) int { return a.lo - b.lo })
	merged := spans[:0]
	for _, s := range spans {
		if n := len(merged); n > 0 && s.lo <= merged[n-1].hi {
			merged[n-1].hi = max(merged[n-1].hi, s.hi)
			continue
		}
		merged = append(merged, s)
	}
	out := make([]string, 0, len(merged))
	for _, s := range merged {
		if s.lo == s.hi {
			out = append(out, strconv.Itoa(s.lo))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", s.lo, s.hi))
		}
	}
	return Set(out)
}
