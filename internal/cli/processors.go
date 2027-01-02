package cli

import (
	"cmp"
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/cpu"
)

// Columns of the lists of processors, and of processes with the busiest first.
var (
	processorFields = []field{
		{name: "Processor"}, {name: "Busy", rank: 4}, {name: "Now", right: true}, {name: "1 min", right: true}, {name: "5 min", right: true}, {name: "15 min", right: true},
		{name: "Programs", right: true}, {name: "Kernel", right: true}, {name: "Packets", right: true}, {name: "Disk", right: true}, {name: "Stolen", right: true},
	}
	processFields = []field{
		{name: "PID", right: true}, {name: "Process"}, {name: "User", rank: 6}, {name: "CPU", right: true}, {name: "Memory", right: true},
		{name: "CPU time", right: true, rank: 5}, {name: "Uptime", right: true, rank: 4}, {name: "Swapped", right: true, rank: 7},
	}
)

func showCPU(s *Shell, ctx context.Context) error {
	u, err := client.Get[cpu.Usage](ctx, s.Client, "/v1/system/cpu", nil)
	if err != nil {
		return err
	}
	return s.show(u, func() {
		n := fmt.Sprintf("%d processors", len(u.Processors))
		if len(u.Processors) == 1 {
			n = "1 processor"
		}
		s.printf("%s, load %.2f, %.2f and %.2f over 1, 5 and 15 minutes\n", n, u.Load[0], u.Load[1], u.Load[2])
		if u.Host {
			s.printf("These are the processors of the host, which this container shares with others.\n")
		}
		s.printf("\n")
		percent := func(v float64) string { return fmt.Sprintf("%.0f%%", v) }
		s.list(processorFields, each(append([]cpu.Processor{u.All}, u.Processors...), func(p cpu.Processor) []string {
			x := p.Now
			return []string{p.Name, s.bar(x.Busy()/100, 10), percent(x.Busy()), percent(p.Minute.Busy()), percent(p.FiveMinutes.Busy()), percent(p.FifteenMinutes.Busy()),
				percent(x.Programs), percent(x.Kernel), percent(x.Packets), percent(x.Disk), percent(x.Stolen)}
		}))
	})
}

func showProcesses(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]cpu.Process](ctx, s.Client, "/v1/system/processes", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.list(processFields, each(l, func(p cpu.Process) []string {
			name, memory, swapped := p.Name, mebibytes(p.Memory), mebibytes(p.Swapped)
			if p.Kernel {
				name, memory, swapped = s.paint(dim, name), "kernel", none
			}
			return []string{strconv.Itoa(p.PID), name, cmp.Or(p.User, none), fmt.Sprintf("%.1f%%", p.Percent), memory, fmt.Sprintf("%.1fs", p.Seconds), duration(time.Duration(p.Uptime) * time.Second), swapped}
		}))
	})
}
