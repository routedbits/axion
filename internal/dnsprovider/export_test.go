package dnsprovider

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// For tests with the users of this package.
var (
	Knot = knot
	At   = at
)

// Nsupdate changes the zone with the program of Knot.
func Nsupdate(t *testing.T, u Updates, what string) error {
	t.Helper()
	cmd := exec.Command("knsupdate", "-y", u.Algorithm+":"+u.Key+":"+u.Secret)
	cmd.Stdin = strings.NewReader(fmt.Sprintf("server %s %d\nzone example.net.\n%s\nsend\n", u.Host, u.Port, what))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// Texts returns all TXT records of a name.
func Texts(t *testing.T, u Updates, name string) string {
	t.Helper()
	m, err := u.ask(t.Context(), name, dnsmessage.TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range m.Answers {
		out = append(out, strings.Join(r.Body.(*dnsmessage.TXTResource).TXT, ""))
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}
