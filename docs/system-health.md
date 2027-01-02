# A look at the router

```
monitor                         everything on one screen
monitor interfaces              bandwidth
monitor bgp                     sessions, which are not established, updates per second
monitor firewall                packets per second and term
show system                     version, memory, CPU
show system hardware            manufacturer, model, firmware, network cards
show system services            BIRD and the daemon: health, memory, restarts
show system cpu                 what each processor does
show system processes           all processes, the busiest first
```

`show system processes | refresh` repeats it until you press `q`.

## Services

A watchdog checks the management daemon and BIRD. A process that ends is
started again within seconds; one that does not answer and does nothing for a
minute is replaced. A busy process is left alone: loading a full table may take
BIRD minutes on a small machine.

If the whole system hangs for a minute, it restarts by itself. A watchdog in the
hardware does that, or one that the hypervisor offers (`i6300esb` or iTCO). Without one,
the kernel does it with a timer, which works as long as the kernel itself is alive.

After a restart, BIRD gets its configuration again, and interfaces, routes and
filters are compared with the configuration and repaired.

```
show system services                    all of them, with state and restarts
show system services ntp                one, with its last error and messages
request system service restart bird      all sessions restart
request system service restart axion     management only, routing goes on
request system service restart ntp       only this part of the management daemon
```

The management daemon has many parts, such as `ntp`, `backup`, `certificates` or
`dhcp:eth0`. If one fails or hangs, only that one is started again, at first after a second,
and after at most 5 minutes if it keeps failing. The others, your login and routing do not
notice. The parts have no memory or CPU time of their own in the list, because they share
those of `axion`.

## When the router is busy

`show system cpu` shows how busy each processor is: over the last seconds, and on average over
1, 5 and 15 minutes. The other columns say with what, over the last seconds:

| | |
|---|---|
| `Programs` | BIRD, the daemon and others; `show system processes` tells which. BIRD is busy when many routes change |
| `Kernel` | Work of the kernel for programs, such as installing routes; interrupts, and encryption of WireGuard |
| `Packets` | Forwarding, firewall and NAT |
| `Disk` | Nothing to do, but a program waits for a disk. Counts as idle |
| `Stolen` | The hypervisor gave the time to other virtual machines |

A network card spreads its connections over the processors, so one can be full of packets while
the others idle. The first row is the average of all.

A container sees all processors of its host, but only its own processes.

The metric `axion_cpu_seconds_total` has the same split for each processor.
