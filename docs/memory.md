# Memory

How much memory a router needs, measured with a full internet table: 1,290,000
prefixes, 1,050,000 of them IPv4, all of them installed in the kernel.

* [What needs memory](#what-needs-memory)
* [How it is saved](#how-it-is-saved)
* [Need less](#need-less)
* [When the memory does not suffice](#when-the-memory-does-not-suffice): what stops, and what goes on

| Memory of the VM | Full tables | Loaded after | Available then | Compressed |
|---|---|---|---|---|
| 1024 MB | 1 | 2 min | 37 to 43 MB | 0 |
| 768 MB or less | 1 | does not fit | | |

**Take 1 GB for one full table, 2 GB for two**, and more if you can: tables grow, and an
upgrade needs memory too. BIRD has a limit, so that the router stays reachable when a
table does not fit: about 600 MB with 1 GB, and 1.3 GB with 2 GB. Beyond it, [BGP is
stopped](#when-the-memory-does-not-suffice) for a while.
Without a full table, 256 MB are enough. With less, an upgrade can take so much of the
memory that the router does not answer meanwhile, or restarts.

**RPKI comes on top**: with it and a full table, take 2 GB.

These numbers come from a synthetic table with realistic lengths of prefixes, AS
paths and communities, in VMs whose processor was emulated. Real tables differ
somewhat, and real VMs load much faster.

## What needs memory

* **BIRD**: about 450 MB for one full table and 250 MB for each further one,
  because attributes that are equal are stored once.
* **The kernel**: about 330 MB for a full table, no matter how many neighbors
  send it.
* **The rest**: less than 100 MB, of which the management daemon has 10 to 20 MB.

`show system memory` tells how much is in use. These statements cost memory:

| Statement | Cost |
|---|---|
| `keep-filtered` | Routes that a policy rejects stay in memory |
| BMP before the policy | Keeps what neighbors sent besides what became of it |
| Each neighbor with a full table | 250 MB |
| An import policy with `rpki` | Up to 30 MB for a full table, and routes that it rejects stay in memory |
| Each [DNS server](dns.md) | About 7 MB with small zones, and never more than its `memory-limit`, also not compressed |
| `rpki server` | About 540 MB for the 1,050,000 prefixes of a public server in December 2026. A second server with the same data adds about a sixth |

## How it is saved

* **Compressed memory.** What is not used for a while is compressed instead of
  written to a disk (zram). BIRD may use it for an eighth of the memory. Without it, a
  VM with 768 MB stopped answering while it loaded a full table, and did not recover within
  25 minutes. It costs processor time, so it is no replacement for memory.
* **Shorter pauses.** When a large table begins to fill the memory, a machine with one
  processor stops for moments while the kernel looks for something to compress. The older of
  its two methods is in use, because the newer one (MGLRU) stopped our emulated test VM with
  448 MB for longer: 12 seconds in total on average, against 7.
* **No copies.** The daemon never reads whole tables. Displays page through BIRD.
* **A small system**: no systemd, one program besides BIRD.

## Need less

* A default route instead of a full table, if there is one upstream: ask for
  "default only" or "default plus customers", or accept only these in the import
  [policy](policy.md).
* Reject prefixes longer than /24 and /48, which you should do anyway.
* Keep the full table in BIRD, but install only a part in the kernel, if a
  default route covers the rest: see `forwarding-table` in the
  [reference](reference/configuration.md).
* Set a `prefix-limit`, so that the mistake of a neighbor does not become yours. It counts
  accepted routes. With `keep-filtered`, or BMP before the policy, rejected ones need memory
  too: add a `receive-limit`, which counts everything that the neighbor sends.

If the memory still does not suffice, be it for routes or for RPKI data, the router
[stops BGP and RPKI before it freezes](#when-the-memory-does-not-suffice).

## When the memory does not suffice

A machine without memory does not fail, it crawls: it spends its time on moving
memory around, forwards badly and answers nobody. The router ends that state
before you have to pull the plug:

1. BIRD has a limit, so that some memory is always left for the rest: the API, SSH and
   the firewall keep working. `show system memory` tells whether BIRD was stopped.
   The management daemon must not take the memory of BIRD either. If it leaks, it starts
   again: when it uses a quarter of the memory on machines with less than about 512 MB,
   and 96 to 192 MB on others. Routing goes on, but logins and changes that are not
   committed are lost. It waits for a commit to be confirmed, and if it happens again and
   again, the pauses grow to an hour. If the memory runs out faster than that, the kernel
   ends it at 128 to 256 MB. The small machines do not have this second limit, and their
   watchdog reboots them.
2. If nothing could run for want of memory for 40 % of the time, two minutes long,
   or for 70 %, ten seconds long, or if the machine stood still for ten seconds,
   or if BIRD reached its limit and the kernel ended it, **BGP and RPKI are stopped**: BIRD starts
   again with all sessions down and connects to no RPKI server, as their data may be what is too
   large. Neighbors use other paths; static routes, interfaces and the firewall stay.
3. After 5 minutes both may start again. If that fails, the pause is 10
   minutes, then 20, up to an hour.
4. If the machine still crawls without BGP, it reboots.

The log says when BIRD or the daemon has used 70 % of its limit, and why the daemon was
started again. `show system memory` shows how much of the limits is used, and how many
processes were ended for want of memory since the start. If the memory runs out before
anything reaches a limit, the kernel ends what uses the most, and rather BIRD than the
management. The metrics `axion_service_memory_limit_bytes`,
`axion_service_memory_limit_used_bytes` and `axion_service_memory_ends_total` tell the
same.

Little free memory alone is no reason to stop, because a table that just fits is
fine. `show system memory`, the login message and the metrics
`axion_memory_stalled_ratio` and `axion_bgp_held` show what is going on.

```
show system memory
request system resume-bgp        after you made room, without waiting
```

It is better not to get there: a `prefix-limit` for each neighbor stops the one
that sends too much instead of all, and [memory.md](#memory) tells how much a
table needs. The defaults can be changed:

```axion
system {
    memory-protection {
        retry-minutes 15;
    }
}
```

`disable` turns it off. In a container it is not active; limit the memory of the
container instead.
