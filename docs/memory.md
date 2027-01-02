# Memory

Memory requirements with full routing tables, ways to reduce the memory usage, and the protection
against insufficient memory.

* [Requirements](#requirements): recommended sizes
* [Memory usage](#memory-usage): what the components and statements use
* [Reduce memory usage](#reduce-memory-usage): policies and limits
* [Memory protection](#memory-protection): behavior when memory is insufficient
* [How memory is saved](#how-memory-is-saved): compression and design

## Requirements

| Use | Recommended memory |
|---|---|
| No full table | 256 MB |
| One full table | 1 GB |
| Two full tables | 2 GB |
| One full table and RPKI | 2 GB |

Allocate more if possible, because the internet routing table grows, and an upgrade also requires
memory. With less than 256 MB, the router may not respond during an upgrade, or may restart.
An idle [container](containers.md) uses about 20 MB. For the processor and network cards, see
[Performance](performance.md).

Measurements with one full table:

| Memory of the VM | Loaded after | Available afterward | Compressed |
|---|---|---|---|
| 1024 MB | 2 min | 37 to 43 MB | 0 |
| 768 MB or less | does not fit | | |

The values were measured with a synthetic table of 1,290,000 prefixes (1,050,000 of them IPv4),
with realistic prefix lengths, AS paths, and communities. All routes were installed in the kernel.
The processor of the VMs was emulated. Actual tables differ somewhat, and actual VMs load them much
faster.

BIRD has a memory limit, so that the router remains reachable if a table does not fit: about 600 MB
on a machine with 1 GB, and 1.3 GB with 2 GB. Above this limit, [BGP is stopped
temporarily](#memory-protection).

## Memory usage

| Component | Memory |
|---|---|
| BIRD | About 450 MB for the first full table, and 250 MB for each additional one, because identical attributes are stored once |
| Kernel | About 330 MB for a full table, regardless of the number of neighbors |
| Everything else | Less than 100 MB, including 10 to 20 MB for the management daemon |

These statements require additional memory:

| Statement | Memory |
|---|---|
| `keep-received` | Stores rejected routes |
| BMP with `pre-policy` | Stores all routes as received, in addition to the result of the policy |
| Each neighbor with a full table | 250 MB |
| An import policy with `rpki` | Up to 30 MB for a full table, and stores rejected routes |
| Each [DNS server](dns.md) | About 7 MB with small zones, and at most its `memory-limit`, including compressed memory |
| `rpki server` | About 540 MB for the 1,050,000 prefixes of a public server in December 2026. A second server with the same data adds about a sixth |

`show system memory` shows the current usage.

## Reduce memory usage

* With a single provider, use a default route instead of a full table. Ask the provider for
  "default only" or "default plus customers", or accept only these routes in the import
  [policy](policy.md).
* Reject prefixes longer than /24 and /48. This is recommended in any case.
* Keep the full table in BIRD, but install only some routes in the kernel if a default route covers
  the rest, see [Forwarding table policy](policy.md#forwarding-table-policy).
* Set a `prefix-limit` for each neighbor, so that an error of one neighbor does not affect the
  others. It counts accepted routes. With `keep-received` or BMP with `pre-policy`, rejected routes
  also use memory: add a `receive-limit`, which counts all received routes. See [Prefix
  limits](bgp.md#prefix-limits).

## Memory protection

A machine with insufficient memory usually does not fail immediately. It becomes very slow,
forwards poorly, and no longer responds. The router detects this state and stops BGP before it
becomes unreachable:

1. **Memory limits.** BIRD has a memory limit, so that memory remains available for the API, SSH,
   and the firewall.
2. **BGP and RPKI are stopped** if one of these conditions is met: all processes were stalled by
   insufficient memory for 40 % of the time over two minutes, or for 70 % over ten seconds; the
   whole machine was stalled for ten seconds; or the kernel terminated BIRD at its limit. BIRD then
   restarts with all BGP sessions and RPKI servers disabled. Neighbors use other paths. Static
   routes, interfaces, and the firewall continue to work.
3. **BGP and RPKI start again** after 5 minutes. If the problem recurs, the pause increases to 10
   and 20 minutes, up to an hour.
4. **The machine restarts** if it is still stalled without BGP.

A small amount of free memory alone does not trigger the protection, because a table that just fits
is not a problem.

```
show system memory
request system resume-bgp        start BGP now, after you have freed memory
```

`system memory-protection` changes the initial pause. `disable` turns the protection off:

```axion
system {
    memory-protection {
        retry-minutes 15;
    }
}
```

In a container, the protection is not active. Limit the memory of the container instead.

### Limit of the management daemon

The management daemon also has a limit. If its memory usage reaches a quarter of the memory on
machines with less than about 512 MB, or 96 to 192 MB on others, it restarts. Routing continues,
but logins and uncommitted changes are lost. The daemon waits for a pending `commit confirmed`, and
repeated restarts are delayed by up to an hour.

If its usage grows too quickly for this, the kernel terminates it at 128 to 256 MB. Machines with
less than about 512 MB do not have this second limit. There, the watchdog restarts the machine.

### Monitoring

* The log contains a message when BIRD or the management daemon has used 70 % of its limit, and the
  reason for a restart of the daemon.
* `show system memory` shows how much of each limit is used, and how many processes were terminated
  because of insufficient memory since the start.
* If memory runs out before a limit is reached, the kernel terminates the largest process, and
  prefers BIRD to the management daemon.
* `show system memory` and the login message show whether BGP is stopped.

| Metric | Meaning |
|---|---|
| `axion_bgp_held` | BGP is stopped by the memory protection |
| `axion_memory_stalled_ratio` | Share of time in which all processes were stalled |
| `axion_service_memory_limit_bytes`, `axion_service_memory_limit_used_bytes` | Limits and their usage |
| `axion_service_memory_ends_total` | Terminated processes |

## How memory is saved

* **Compressed memory (zram).** Memory that is not in active use is compressed, and never written
  to a disk. BIRD can use an eighth of the memory for this. Without compression, a VM with 768 MB
  stopped responding while it loaded a full table, and did not recover within 25 minutes.
  Compression uses CPU time, so it does not replace memory.
* **Shorter interruptions.** When a large table begins to fill the memory, a machine with one
  processor pauses briefly while the kernel selects memory to compress. The router uses the older
  of two kernel algorithms, because the newer one (MGLRU) paused an emulated test VM with 448 MB
  for longer: 12 seconds in total on average, compared with 7.
* **No copies of the routing table.** The management daemon never loads whole tables. Commands read
  them from BIRD in pages.
* **A small system.** It does not use systemd, and runs one program in addition to BIRD.
