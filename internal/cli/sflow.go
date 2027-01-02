package cli

import (
	"cmp"
	"context"
	"fmt"
	"strconv"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/sflow"
	"github.com/routedbits/axion/internal/vrf"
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
		s.summary([][2]string{{"Agent address", st.Agent}, {"Lost samples", count(st.Lost)}, {"Last error", st.Error}})
		s.printf("\n")
		s.sorted([]field{{name: "Interface"}, {name: "Index", right: true}, {name: "Rate", right: true}, {name: "Samples", right: true}}, each(st.Interfaces, func(i sflow.InterfaceStatus) []string {
			index := none
			if i.Index > 0 {
				index = strconv.Itoa(i.Index)
			}
			return []string{i.Name, index, fmt.Sprintf("1/%d", i.Rate), count(i.Samples)}
		}))
		for _, c := range st.Collectors {
			s.printf("\n")
			s.title("Collector "+c.Name, "")
			s.facts([][2]string{{"Instance", cmp.Or(c.Instance, vrf.Default)}, {"Address", c.Address.String()}, {"Datagrams", fmt.Sprintf("%s sent, %s failed", count(c.Datagrams), count(c.Failed))}, {"Last error", c.Error}})
		}
	})
}
