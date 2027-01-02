# System health

Display the state of the system, its services, and its processors. For memory, see
[Memory](memory.md). For alerts, see [Grafana dashboards](grafana.md#alerts).

## System overview

| Command | Output |
|---|---|
| `monitor` | Live overview on one screen |
| `monitor interfaces` | Live bandwidth of the interfaces |
| `monitor bgp` | Live sessions and update rates |
| `monitor firewall` | Live packet rates of each term |
| `show system` | Version, uptime, CPU, memory, fingerprints |
| `show system hardware` | Manufacturer, model, firmware, network cards |
| `show system services` | State, memory, and restarts of the services |
| `show system cpu` | Usage of each processor |
| `show system processes` | All processes, sorted by CPU usage |
| `show system memory` | Memory usage and [memory protection](memory.md#memory-protection) |

Add `| refresh` to repeat a command until you press `q`.

## Services and watchdogs

```
show system services                    all services
show system services ntp                one service, with its last error and messages
request system service restart ntp      restart a part of the management daemon
request system service restart axion    restart the management daemon; routing continues
request system service restart bird     restart BIRD; all BGP sessions restart
```

```
admin@edge1> show system services
Service         State    Uptime  Restarts    Memory  Swapped  CPU time  User   PID
axion           healthy   1m42s         0  23.3 MiB  0.0 MiB      0.2s  axion   18
backup          healthy   1m42s         0         -        -         -  -        -
bird            healthy   1m42s         0   5.5 MiB  0.0 MiB      0.0s  bird    17
...
```

Failures are corrected automatically at three levels:

| Level | Detection | Reaction |
|---|---|---|
| Part of the management daemon, such as `ntp`, `backup`, `certificates`, or `dhcp:eth0` | It fails or stops responding | Only this part is restarted, after one second at first, and after up to 5 minutes if it continues to fail. Other parts, logins, and routing are not affected |
| Process: the management daemon or BIRD | It exits, or does not respond and does no work for a minute | It is restarted within seconds. A busy process is not restarted, because loading a full table can take BIRD minutes on a small machine |
| System | It does not respond for a minute | A watchdog restarts the machine. This is a hardware watchdog, one from the hypervisor (`i6300esb` or iTCO), or a kernel timer if neither is available. The kernel timer requires that the kernel still runs |

After a restart, BIRD receives its configuration again, and interfaces, routes, and filters are
compared with the configuration and corrected.

Parts of the management daemon have no memory or CPU values of their own, because they share those
of `axion`.

## CPU usage

`show system cpu` shows the usage of each processor over the last seconds, and the average over 1,
5, and 15 minutes. The first row is the average of all processors:

```
admin@edge1> show system cpu
4 processors, load 3.75, 2.44 and 1.60 over 1, 5 and 15 minutes
These are the processors of the host, which this container shares with others.

Processor  Busy        Now  1 min  5 min  15 min  Programs  Kernel  Packets  Disk  Stolen
all        ▎·········   3%    20%    21%     21%        1%      1%       1%    0%      0%
0          ▎·········   3%    20%    21%     21%        1%      1%       1%    0%      0%
1          ▎·········   3%    20%    21%     21%        2%      1%       0%    0%      0%
2          ▎·········   2%    22%    23%     23%        1%      1%       1%    0%      0%
3          ▎·········   3%    19%    20%     20%        2%      1%       0%    0%      0%
```

| Column | Time spent on |
|---|---|
| `Programs` | BIRD, the management daemon, and other processes. `show system processes` lists them. BIRD uses more CPU time when many routes change |
| `Kernel` | Kernel work for programs, such as the installation of routes, and interrupts and WireGuard encryption |
| `Packets` | Forwarding, firewall, and NAT |
| `Disk` | Idle while a program waits for a disk |
| `Stolen` | Time that the hypervisor gave to other virtual machines |

* **One processor is saturated while others are idle:** the network card assigns each connection to
  one processor. Check the queues with `show interfaces eth0 offload`, see [Hardware
  offload](interfaces.md#hardware-offload).
* **High `Stolen` values:** the host of the virtual machine is overloaded.
* A container shows all processors of its host, but only its own processes.
* The metric `axion_cpu_seconds_total` contains the same categories for each processor.
