package cli

import (
	"context"
	"fmt"
	"strconv"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/sflow"
)

func showSFlow(s *Shell, ctx context.Context) error {
	st, err := client.Get[sflow.Status](ctx, s.Client, "/v1/sflow", nil)
	if err != nil {
		return err
	}
	return s.show(st, func() {
		if len(st.Collectors) == 0 {
			s.printf("sFlow is not configured.\n")
			return
		}
		if st.Agent != "" {
			s.printf("Agent address: %s\n", st.Agent)
		}
		s.printf("Lost samples:  %s\n", count(st.Lost))
		if st.Error != "" {
			s.paragraph("Error: " + st.Error)
		}
		s.printf("\n")
		s.sorted([]field{{name: "Interface"}, {name: "Index", right: true}, {name: "Rate", right: true}, {name: "Samples", right: true}}, each(st.Interfaces, func(i sflow.InterfaceStatus) []string {
			index := none
			if i.Index > 0 {
				index = strconv.Itoa(i.Index)
			}
			return []string{i.Name, index, fmt.Sprintf("1/%d", i.Rate), count(i.Samples)}
		}))
		for _, c := range st.Collectors {
			s.printf("\nCollector %s\n", c.Name)
			s.printf("  Address:   %s\n", c.Address)
			if c.Instance != "" {
				s.printf("  Instance:  %s\n", c.Instance)
			}
			s.printf("  Datagrams: %s sent, %s failed\n", count(c.Datagrams), count(c.Failed))
			if c.Error != "" {
				s.paragraph("  Error: " + c.Error)
			}
		}
	})
}
