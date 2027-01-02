package backup

import (
	"context"
	"reflect"
	"strconv"
	"testing"

	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, append(Feature{}.Schema(), &schema.Node{Name: "routing-instances", Help: "h", Kind: schema.List, Type: vrf.NameType},
		&schema.Node{Name: "system", Help: "h", Children: []*schema.Node{{Name: "host-name", Help: "h", Kind: schema.Leaf, Type: schema.Name}}}), text)
}

func TestApply(t *testing.T) {
	var got []backup.Destination
	f := Feature{Configure: func(l []backup.Destination) { got = l }}
	private, _ := testutil.SSHKey(t, "")
	c := parse(t, `routing-instances { mgmt; } system { host-name Edge1; backup {
  a { url https://git.example.net/x.git; password p; }
  b { url git@git.example.net:x.git; branch routers/edge1; host-key "`+key+`"; private-key `+strconv.Quote(private)+`; include-secrets; include-zones; routing-instance mgmt; } } }`)
	testutil.WantErrors(t, append(config.Validate(c), f.Validate(c)...))
	if err := f.Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	want := []backup.Destination{
		{Name: "a", URL: "https://git.example.net/x.git", Branch: "main", Directory: "edge1", Password: "p", Hostname: "Edge1"},
		{Name: "b", URL: "git@git.example.net:x.git", Branch: "routers/edge1", Directory: "edge1", HostKeys: []string{key}, PrivateKey: private, IncludeSecrets: true, IncludeZones: true, Instance: "mgmt", Hostname: "Edge1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestValidate(t *testing.T) {
	private, _ := testutil.SSHKey(t, "")
	testutil.WantErrors(t, Feature{}.Validate(parse(t, `system { backup {
  a { url https://x/y; }
  b { url https://x/y; }
  c { url git@x:y; password p; }
  d { url https://x/z; host-key "`+key+`"; }
  e { url https://x/a; private-key `+strconv.Quote(private)+`; } } }`)),
		"backup b: a uses the same branch", "backup c: username and password are for https", "backup d: host-key is for ssh", "backup e: private-key is for ssh")
}
