package cli

import (
	"strings"
	"testing"
)

func TestTableFits(t *testing.T) {
	draw := func(columns int) string {
		c := newConsole()
		c.columns, c.lines = columns, 24
		var out strings.Builder
		s := &Shell{Out: &out, screen: &screen{Terminal: c}, plain: true}
		if columns == 0 {
			s.screen = nil
		}
		s.table(func(row func(...any)) {
			row("Prefix", "Next hop", optional(1, "MED"), optional(2, "Age"), freeText(3, "Description"), "AS path")
			row("10.0.0.0/8", "192.0.2.1", 5, "3d4h", "customer in the north", "64500 64501 64502 64503 64504 64505 i")
			row("2001:db8:1234:5678::/64", "2001:db8:ffff::1", 10, "", "", "64500 i")
		})
		return out.String()
	}
	for columns, want := range map[int]string{
		0: `
Prefix                   Next hop          MED  Age   Description            AS path
10.0.0.0/8               192.0.2.1           5  3d4h  customer in the north  64500 64501 64502 64503 64504 64505 i
2001:db8:1234:5678::/64  2001:db8:ffff::1   10                               64500 i
`,
		100: `
Prefix                   Next hop          MED  Age   Description            AS path
10.0.0.0/8               192.0.2.1           5  3d4h  customer in the north  64500 64501 64502 64503
                                                                             64504 64505 i
2001:db8:1234:5678::/64  2001:db8:ffff::1   10                               64500 i
`,
		80: `
Prefix                   Next hop          MED  Age   AS path
10.0.0.0/8               192.0.2.1           5  3d4h  64500 64501 64502 64503
                                                      64504 64505 i
2001:db8:1234:5678::/64  2001:db8:ffff::1   10        64500 i
`,
		50: `
Prefix      Next hop          AS path
10.0.0.0/8  192.0.2.1         64500 64501 64502
                              64503 64504 64505 i
2001:db8:1234:5678::/64
            2001:db8:ffff::1  64500 i
`,
	} {
		if got := draw(columns); got != want[1:] {
			t.Errorf("%d columns:\n%swant:\n%s", columns, got, want[1:])
		}
	}
}
