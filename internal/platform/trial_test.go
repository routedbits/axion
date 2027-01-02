package platform

import (
	"io"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/image"
)

type twoSlots struct{ System }

func (twoSlots) Slots() ([]image.Slot, error) { return []image.Slot{{Name: "a"}, {Name: "b"}}, nil }
func (twoSlots) BootSlot(string) (*image.Manifest, error) {
	return &image.Manifest{}, nil
}
func (twoSlots) Confirm() error { return nil }
func (twoSlots) Upgrade(io.Reader, api.UpgradeOptions) (*image.Manifest, error) {
	return &image.Manifest{}, nil
}

// TestFailedVersion: the previous version knows why the new one was not kept, until another
// image takes its place, it is kept after all, or the user decides for the running one.
func TestFailedVersion(t *testing.T) {
	file := filepath.Join(t.TempDir(), "failed.json")
	a := &Machine{System: twoSlots{}, Slot: "a", Version: "1.0", Trial: file}
	b := &Machine{System: twoSlots{}, Slot: "b", Version: "2.0", Trial: file}
	for name, end := range map[string]func() error{
		"upgrade": func() error { _, err := a.Upgrade(nil, api.UpgradeOptions{}); return err },
		"kept":    b.Confirm,
		"refused": func() error { _, err := a.BootSlot("a"); return err },
	} {
		if err := b.GaveUp("it is bad"); err != nil {
			t.Fatal(err)
		}
		if f := a.gaveUp(); f == nil || f.Version != "2.0" || f.Slot != "b" || f.Time.IsZero() || f.Reason != "it is bad" {
			t.Errorf("%s: %+v", name, f)
		}
		if l, err := a.Slots(); err != nil || l[0].Failed != "" || l[1].Failed != "it is bad" {
			t.Errorf("%s: %+v, %v", name, l, err)
		}
		if f := b.gaveUp(); f != nil {
			t.Errorf("%s: the version itself says %+v", name, f)
		}
		if _, err := a.BootSlot("b"); err != nil || a.gaveUp() == nil {
			t.Errorf("%s: it is forgotten before another attempt: %v", name, err)
		}
		if err := b.GaveUp(strings.Repeat("ä", 1<<20)); err != nil {
			t.Fatal(err)
		}
		if f := a.gaveUp(); f == nil || !utf8.ValidString(f.Reason) || len(f.Reason) > maxReason+3 {
			t.Errorf("%s: a long reason: %+v", name, f)
		}
		if err := end(); err != nil || a.gaveUp() != nil {
			t.Errorf("%s: %+v, %v", name, a.gaveUp(), err)
		}
	}
}
