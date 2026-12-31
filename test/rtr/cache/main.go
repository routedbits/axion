// Cache is an RPKI cache for tests that runs in a container. Its data is in a
// file and may change: a line for each origin, as "192.0.2.0/24 24 65001".
package main

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/routedbits/axion/test/rtr"
)

func main() {
	c, err := rtr.Listen(":323", 1, read(os.Args[1]))
	if err != nil {
		log.Fatal(err)
	}
	for range time.Tick(200 * time.Millisecond) {
		c.Set(read(os.Args[1]))
	}
}

func read(file string) (l []rtr.Origin) {
	b, err := os.ReadFile(file)
	if err != nil {
		log.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		var o rtr.Origin
		if _, err := fmt.Sscan(line, &o.Prefix, &o.Max, &o.AS); err == nil {
			l = append(l, o)
		}
	}
	return l
}
