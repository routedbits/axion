package cli

import (
	"context"
	"strings"
	"testing"
)

func TestScript(t *testing.T) {
	r := newRig(t)
	script := func(text string) (string, error) {
		var b strings.Builder
		s := &Shell{Client: r.Client, Out: &b, Confirm: func(string) bool { return true }}
		err := s.Script(context.Background(), strings.NewReader(text))
		return b.String(), err
	}
	out, err := script(`# a comment
configure
load merge
system { login { message "from a script"; } }
.

edit system login
set banner hello
commit
exit
run show configuration system login
`)
	if err != nil {
		t.Fatal(err)
	}
	r.contains(out, "commit complete", "from a script", "banner hello")
	if _, err := script("show system\nbogus\nconfigure\n"); err == nil || !strings.Contains(err.Error(), "line 2: bogus: unknown command") {
		t.Errorf("err = %v", err)
	}
	if out, err := script("exit\nbogus\n"); err != nil {
		t.Errorf("%v %s", err, out)
	}
}
