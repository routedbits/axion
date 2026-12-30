// Package testutil has helpers shared by the tests of features.
package testutil

import (
	"errors"
	"strings"
	"testing"

	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/schema"
)

// Config parses text with the schema of a feature.
func Config(t testing.TB, nodes []*schema.Node, text string) *config.Node {
	t.Helper()
	root, err := schema.Merge(nodes)
	if err != nil {
		t.Fatal(err)
	}
	c := config.New(root)
	if err := c.ParseText(text); err != nil {
		t.Fatal(err)
	}
	return c
}

// WantErrors checks that errs has one error per wanted substring, in order.
func WantErrors(t testing.TB, errs []error, want ...string) {
	t.Helper()
	if len(errs) != len(want) {
		t.Errorf("got %d errors, want %d: %v", len(errs), len(want), errors.Join(errs...))
		return
	}
	for i, w := range want {
		if !strings.Contains(errs[i].Error(), w) {
			t.Errorf("error %q does not contain %q", errs[i], w)
		}
	}
}
