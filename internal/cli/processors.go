package cli

import (
	"cmp"
	"context"
	"fmt"
	"time"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/cpu"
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
		percent := func(v float64) amounts { return amounts(fmt.Sprintf("%.0f%%", v)) }
		s.table(func(row func(...any)) {
			row("Processor", optional(1, "Busy"), "Now", "1 min", "5 min", "15 min", "Programs", "Kernel", "Packets", "Disk", "Stolen")
			for _, p := range append([]cpu.Processor{u.All}, u.Processors...) {
				x := p.Now
				row(p.Name, s.bar(x.Busy()/100, 10), percent(x.Busy()), percent(p.Minute.Busy()), percent(p.FiveMinutes.Busy()), percent(p.FifteenMinutes.Busy()),
					percent(x.Programs), percent(x.Kernel), percent(x.Packets), percent(x.Disk), percent(x.Stolen))
			}
		})
	})
}

func showProcesses(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]cpu.Process](ctx, s.Client, "/v1/system/processes", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.table(func(row func(...any)) {
			row("PID", "Process", optional(3, "User"), "CPU", optional(2, "CPU time"), "Memory", optional(4, "Swapped"), optional(1, "Uptime"))
			for _, p := range l {
				name, memory, swapped := p.Name, mebibytes(p.Memory), mebibytes(p.Swapped)
				if p.Kernel {
					name, memory, swapped = s.paint(dim, name), "kernel", "-"
				}
				row(p.PID, name, cmp.Or(p.User, "-"), amounts(fmt.Sprintf("%.1f%%", p.Percent)), amounts(fmt.Sprintf("%.1fs", p.Seconds)),
					amounts(memory), amounts(swapped), amounts(duration(time.Duration(p.Uptime)*time.Second)))
			}
		})
	})
}
