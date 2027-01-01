package cli

import (
	"testing"

	"github.com/routedbits/axion/internal/bird"
)

func TestRouteToName(t *testing.T) {
	r := newRig(t)
	r.Names = map[string][]string{"www.example.com.": {"10.0.0.1", "2001:db8::1", "2001:db9::1"}, "far.example.com.": {"2001:db9::1"}, "half.example.com.": {"10.0.0.1", "no answer for inet6"}}
	r.contains(r.run("show route www.example.com"), "www.example.com is 10.0.0.1, 2001:db8::1, 2001:db9::1\nNo route found for 2001:db9::1\n\n", "10.0.0.0/8", "2001:db8::/32")
	r.contains(r.run("show route far.example.com inet6 detail"), "No route found for 2001:db9::1\n")
	r.contains(r.run("show route www.example.com | display json"), `"lookup"`, `"without_route"`)
	r.contains(r.run("show route www.example.com count"), "4\n")
	r.contains(r.run("show route half.example.com"), "The lookup for inet6 failed\n\n")
	r.fails("show route no.example.com", "no.example.com has no address")
}

// TestInactiveReasons: there are words for all of them.
func TestInactiveReasons(t *testing.T) {
	for _, r := range []string{bird.ByPreference, bird.ByNextHop, bird.ByStale, bird.ByLocalPreference, bird.ByAIGP, bird.ByPathLength, bird.ByOrigin,
		bird.ByMED, bird.ByExternal, bird.ByIGPMetric, bird.ByRouterID, bird.ByClusterList, bird.ByAddress} {
		if inactive[r] == "" {
			t.Errorf("%s has none", r)
		}
	}
}
