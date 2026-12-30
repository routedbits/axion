package guest

import (
	"context"
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/schema"
)

func TestApply(t *testing.T) {
	for text, want := range map[string]guest.Options{
		"":                                    {},
		"system { guest-agent { disable; } }": {Disabled: true},
		"system { guest-agent { no-shutdown; no-freeze; no-addresses; } }": {NoShutdown: true, NoFreeze: true, NoAddresses: true},
	} {
		c := config.New(&schema.Node{Children: Feature{}.Schema()})
		if err := c.ParseText(text); err != nil {
			t.Fatal(err)
		}
		var got guest.Options
		if err := (Feature{Configure: func(o guest.Options) { got = o }}).Apply(context.Background(), c); err != nil || got != want {
			t.Errorf("%s: %+v, %v", text, got, err)
		}
	}
}
