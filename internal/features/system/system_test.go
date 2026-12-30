package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/testutil"
)

type fakeListener struct{ addrs []string }

func (f *fakeListener) Listen(a []string) error { f.addrs = a; return nil }

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, Feature{}.Schema(), text)
}

func TestApply(t *testing.T) {
	var host string
	l := &fakeListener{}
	f := Feature{
		SetHostname: func(h string) error { host = h; return nil },
		ResolvConf:  filepath.Join(t.TempDir(), "resolv.conf"), API: l,
	}
	tests := []struct {
		in, host, resolv string
		addrs            []string
	}{
		{"", "axion", "", nil},
		{"system { host-name r1; name-server [ 192.0.2.53 2001:db8::53 ]; services { api { enable; } } }", "r1",
			"nameserver 192.0.2.53\nnameserver 2001:db8::53\n", []string{":8443"}},
		{"system { services { api { enable; port 443; listen-address [ 192.0.2.1 2001:db8::1 ]; } } }", "axion", "",
			[]string{"192.0.2.1:443", "[2001:db8::1]:443"}},
		{"system { services { api { port 443; } } }", "axion", "", nil}, // not enabled
	}
	for _, tt := range tests {
		if err := f.Apply(context.Background(), parse(t, tt.in)); err != nil {
			t.Fatal(err)
		}
		resolv, err := os.ReadFile(f.ResolvConf)
		if err != nil || host != tt.host || string(resolv) != tt.resolv || !slices.Equal(l.addrs, tt.addrs) {
			t.Errorf("%s:\nhost %q resolv %q addrs %q err %v", tt.in, host, resolv, l.addrs, err)
		}
	}
	f.SetHostname = func(string) error { return errors.New("denied") }
	if f.Apply(context.Background(), parse(t, "")) == nil {
		t.Error("error lost")
	}
}

func TestPasswordIsStoredHashed(t *testing.T) {
	c := parse(t, "system { login { user jo { class super-user; authentication { plain-text-password hunter2hunter2; } } } }")
	text := config.Text(c, config.Options{})
	if strings.Contains(text, "hunter2") || !strings.Contains(text, "encrypted-password $pbkdf2") {
		t.Errorf("got %s", text)
	}
	testutil.WantErrors(t, Feature{}.Validate(c))
}

func TestValidatePreventsLockout(t *testing.T) {
	testutil.WantErrors(t, Feature{}.Validate(parse(t, "")))
	testutil.WantErrors(t, Feature{}.Validate(parse(t, "system { login { user jo { class super-user; } user al { class operator; } } }")), "at least one user")
}
