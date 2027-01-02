# Operations

The [command reference](reference/cli.md) lists everything. The router has the
manual too:

```
help                                contents
help bgp                            this manual, page by page
help bgp multihop                   only what is said about multihop
help show route                     a command and its options
help configuration hold-time        a statement, wherever it is
help search blackhole               search everything
```

`man` does the same. `?` lists what may follow, Tab completes. `<enter>` in the list means that the
command can be run as it is.

* [Output](#output): JSON, filters, pages
* [Rename and copy](#rename-and-copy): parts of the configuration
* [Load a configuration from a URL](#load-a-configuration-from-a-url): with a checksum
* [More than one administrator](#more-than-one-administrator): who changes what, and locks
* [A look at the router](#a-look-at-the-router): `monitor` and other displays
* [Troubleshooting](#troubleshooting): where to look first
* [Test several paths](#test-several-paths): one bad link among many
* [Find the path MTU](#find-the-path-mtu): the largest packet that gets through
* [Measure the throughput](#measure-the-throughput): how much fits through a line
* [Services](#services): what runs, and restarts
* [When the router is busy](#when-the-router-is-busy): what uses the processor
* [When the memory does not suffice](#when-the-memory-does-not-suffice): what stops, and what goes on
* [Take a router out of service](#take-a-router-out-of-service): maintenance without loss of packets
* [Upgrade](#upgrade): images, and the way back
* [Recovery](#recovery): a lost password, a broken image
* [Backup](#backup): save and restore the configuration

## Output

| Behind a command | |
|---|---|
| `\| display json` | For programs; every command that shows data can do it |
| `\| match <text>` | Only lines with this text, also in columns that the terminal is too narrow for |
| `\| no-more` | Do not stop when the screen is full |
| `\| refresh [seconds]` | Repeat on a full screen until `q` |
| `\| display request` | The request to the API behind the command, see [API](api.md#find-the-right-request) |
| `\| display set` | Configuration as `set` commands |

In a session, long output of `show` stops when the screen is full. Space goes on by a
page, Enter or the down arrow by a line, `G` to the end, and `q` leaves the rest out.
The up arrow goes back, and `/` searches: `n` finds the next line, `N` the one before. The
left and right arrows show the rest of long lines. What was printed
stays in the history of your terminal. To copy everything, add `| no-more`.

Lists of routes come in parts of 1000, ordered by prefix. In a session the next ones follow when
you get there, and `G` goes on for 10,000. Search and going back know the parts that were
loaded. Elsewhere, and for `| match`, `after <prefix>` continues:
`show route after 10.0.0.0/8`.

Scripts and single commands never stop.

Tables fit the width of the terminal; a serial console has 80 columns. If it is too narrow,
long descriptions are shortened and less important columns are left out:

```
admin@edge1> show bgp
Neighbor        AS  State        For   Description
192.0.2.2    65001  Established  1d3h  Transit A, circuit 4711-ABC
192.0.2.6    65003  Disabled     2h    Exchange, route server 2
2001:db8::3  65002  Active       3m    Peering B
```

`show bgp`, `show interfaces`, `show route` and `show vrrp` have one line for each entry, so that `| match`
finds all of it. Addresses, names, AS numbers and states are never cut: if they do not
fit, the line is longer than the terminal. `-` is what is unknown or does not apply. The
instance has a column if an entry is not in the default one. Errors and everything else are
in `show bgp neighbor 2001:db8::3` and `show interfaces eth0`.

A wider terminal, `| display json` and `| match` have everything, and so do commands without
a terminal.

Without a terminal, colors are left out:
`ssh admin@edge1 'show bgp | display json' | jq '.[].state'`.

Commands can also come from a file. They run until one fails, whose line is
reported:

```sh
ssh admin@edge1 <<'EOF'
configure
set interfaces eth1 description "Exchange"
load merge
policy-options { prefix-list MORE { prefix 198.18.0.0/16; } }
.
commit comment "from a script"
EOF
```

A line with a single dot ends what follows `load`.

## Rename and copy

Everything in the configuration that has a name can get another one, or be copied with
all that is in it:

```
rename policy-options policy-statement IN to policy-statement IMPORT-TRANSIT
copy firewall filter EDGE term web to term web-test
edit protocols bgp
copy group UPSTREAMS neighbor 192.0.2.1 to neighbor 192.0.2.9
rename group UPSTREAMS neighbor 192.0.2.1 to group OTHERS neighbor 192.0.2.1
```

* Behind `to` is another name at the same place, or a path from the current level to
  another place for the same kind of thing, also in a routing instance.
* `rename` changes everything that refers to the old name, and lists it. `copy` changes
  nothing else.
* Names in the arguments of a policy, such as `IN(list=NETS)`, and in the default of a
  parameter stay as they are, because they could mean anything. Parameters and variables
  themselves can be copied but not renamed.
* The new name must not exist. If anything does not fit, nothing changes.
* What is renamed keeps its place in the order, a copy comes directly behind the original.
  `insert` moves it.
* A copy also has the addresses and VLAN tags of the original. The commit fails until they
  are different, where that is necessary.
* **For BGP and the kernel, a neighbor or routing instance with another name is a new one:
  its sessions start again.** To rename an interface moves its configuration to another
  card. For a certificate that the router gets by itself, it asks for a new one.
  Policies, filters and groups can be renamed while they are in use.

## Load a configuration from a URL

```
load merge https://config.example.net/edge1.conf
load replace https://config.example.net/edge1.conf
load set https://config.example.net/commands.txt
```

* Only the candidate changes: look at it with `show | compare` before the `commit`. If
  something fails, it stays as it was.
* `https` checks the certificate. `http` needs the checksum of the file at the end:
  `sha256 <checksum>`.
* The router downloads the file by itself, up to 8 MB. It does not ask itself or
  link-local addresses. Its `management-instance` applies.
* A configuration has secrets. For files with a login, `https://user:password@...`
  works. The log only has the name of the server, but the terminal shows what you type.
  Another way is to [send the file](#backup) with SSH.
* A URL with `?`, `;`, `[` or `]` has to be in quotes:
  `load merge "https://[2001:db8::1]/edge1.conf"`.

## More than one administrator

The candidate is shared: everybody edits the same one, and a `commit` activates the
changes of all. If you leave configuration mode with changes that are not committed, you
are asked whether to discard them, which includes those of others. Whoever only looked
is not asked, and leaves them alone. `exit discard` does the same without the question,
from any level. If a session breaks off, its changes stay.

To work alone:

```
configure exclusive
```

Others can look at the configuration, but neither change nor commit it, until you leave
configuration mode. The lock also ends with your session, however that ends; if the
network fails, after a few minutes. What you have not committed by then is discarded, so
that nobody else activates half of your work. Leaving asks first.

```
show system configuration-lock      who has it, and since when
clear system configuration-lock     take it away, as a super-user
```

Whoever lost it gets an error at the next change, and nothing is committed by accident.
To start, the candidate must have no open changes: `commit` them, or discard them with
`rollback 0`. It also cannot be locked while a `commit confirmed` waits, as nobody else
could confirm it.

## A look at the router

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

## Troubleshooting

| Question | Command |
|---|---|
| Is the host reachable? | `ping 192.0.2.1`, `ping 2001:db8::1 source 2001:db8:ffff::1` |
| Where do packets get lost? | `mtr 1.1.1.1`, with names and AS numbers; `×` in the history is a lost packet |
| Do only some connections suffer? | `mtr 192.0.2.1 paths 16`, see [below](#test-several-paths) |
| Which way do packets take? | `traceroute 1.1.1.1`, shown while it runs |
| Does the MTU fit? | `ping 192.0.2.1 path-mtu`, see [below](#find-the-path-mtu) |
| Which way does a packet go? | `show route 192.0.2.1`, or with a name: `show route www.example.com` |
| Why is a session down? | `show bgp neighbor 192.0.2.1`, `show log source bird match 192.0.2.1` |
| How much does the line carry? | `request speed-test 192.0.2.1`, see [below](#measure-the-throughput) |
| Do packets arrive at all? | `monitor traffic eth0 filter "tcp port 179"` |
| Why is a route missing? | `show route filtered neighbor 192.0.2.1`, needs `keep-filtered` |
| Does the firewall drop it? | `show firewall`, see `control-plane` too |
| Is the router too slow? | `show system cpu`, see [below](#when-the-router-is-busy) |
| Does one processor do all the work? | `show interfaces eth0 offload`, `show system cpu` |
| Is the cable or module bad? | `show interfaces eth0`, `show interfaces eth0 pluggables` |

Routers that share traffic between several links keep the packets of a connection on one of
them. All probes of one `traceroute` or `mtr` look alike to them, so they take the same path;
the next one may take another. `+1` after an address in `mtr` means that one more router has
answered at this distance. Then the path has changed meanwhile, a router shares traffic packet
by packet, or one router answers from several addresses.

`ping` does the same with a `size` of at least 2.

Look at packets in Wireshark:

```sh
ssh admin@edge1 monitor traffic eth0 pcap | wireshark -k -i -
```

## Test several paths

Providers spread traffic over several links, by a hash of addresses and ports. If one of them
loses packets, only some connections suffer. `paths` tests many flows at once. Each has a source
port of its own, which does not change, so it keeps to one path:

```
admin@edge1> mtr 192.0.2.1 paths 6
Flows to 192.0.2.1 with TCP port 443
Flow  Source port  Sent  Lost   Loss   Avg  Best  Worst  Jitter
   1        40719    60     0   0.0%  12.3  12.1   13.0     0.1
   2        41903    60     8  13.3%  12.4  12.1   13.2     0.2
   3        50947    60     0   0.0%  12.3  12.1   12.9     0.1
   4        47809    60    11  18.3%  12.3  12.1   13.1     0.1
   5        50411    60     0   0.0%  12.4  12.2   13.4     0.2
   6        37297    60     0   0.0%  12.3  12.1   12.8     0.1

Hops, with the loss of their flows to 192.0.2.1
Hop  Address       Name                  AS     Flows  Lossy  Sent  Lost   Loss
  1  198.51.100.1  gw.provider.example   64500      6      2   360    19   5.3%
  2  198.51.100.9  ae1.provider.example  64500      4      0   240     0   0.0%
  2  198.51.100.5  ae2.provider.example  64500      2      2   120    19  15.8%
  3  no answer     -                     -          6      2   360    19   5.3%
```

* First it looks for the hops of each flow, which takes half a second for each, and longer if
  some do not answer. Then it sends `count` packets in each flow to the destination, 60 by
  default, one per `interval`, which is at least a second.
* `Lost` are packets to the destination that got no answer within a second. At the hops, it is
  the sum of the flows that go through them, and `Lossy` is how many of these flows have lost
  any. Whether a hop itself answers does not count.
* The column `Note` appears if a router has refused packets to the destination, with its reason.
* If all flows through one hop have loss and the others do not, the fault is likely there, on the
  link to it or behind it. A bad member of a bundle has no address of its own: then only some of
  the flows through the same hops have loss.
* A few lost packets can hit one flow by chance. Look at the numbers, and repeat it with a higher
  `count`. The source ports are others each time.
* `port` is the TCP port at the destination, 443 by default. The router only asks for a connection
  and resets it at once, so the service does not notice. A closed port is fine too, if it refuses
  connections. There is no choice of UDP or ICMP, as many destinations answer only about one such
  packet per second, which looks like loss.
* If the destination answers nothing, it says so and shows the hops without loss.

What it cannot know:

* Answers have a way back of their own. Loss there looks the same, and can depend on the flow
  too.
* If all flows lose packets, that can be anywhere on the part that they share, or at the
  destination.
* A firewall on the way may answer in the name of the destination. Then the path ends there.
* A router that chooses by addresses alone sends all flows the same way. This one does as well,
  if it has several equal routes to the destination.

It sends at most 50 packets per second, in 2 to 32 flows, with a `count` of up to 1000. `count` times
`interval` is at most an hour, and the search for the hops comes on top. `size` and
`do-not-fragment` are not possible with `paths`.

## Find the path MTU

If small pings work but connections hang, a link on the way may have a smaller MTU than the
interface, and nobody says so. `path-mtu` finds the largest packet that gets through:

```
admin@edge1> ping 192.0.2.1 path-mtu
Searching the path MTU to 192.0.2.1 (192.0.2.1)
 1280 bytes: 12.31 ms
  100 bytes: 12.27 ms
 1500 bytes: no answer to 3 probes
 1390 bytes: 12.35 ms
 1445 bytes: 12.38 ms
 1472 bytes: 12.33 ms
 1486 bytes: 12.41 ms
 1493 bytes: no answer to 3 probes
 1489 bytes: 12.36 ms
 1491 bytes: 12.34 ms
 1492 bytes: 12.40 ms
1492 bytes got through, 1493 did not.
No router has reported a limit.
```

* Sizes are those of IP packets with all headers, like the `mtu` of an interface. The `size`
  of a normal ping is only the payload: 28 bytes less for IPv4, 48 less for IPv6.
* It begins with the MTU of the interface. If that gets through, the search is over.
  If a router reports its MTU, that is tried, and one byte more. After 8 different reports,
  further ones are not believed.
* Without reports it takes some seconds, and at most 30. A size counts as too large if 3
  probes get no answer, and smaller ones right after them still do.
* Some destinations limit how many pings they answer, and some lines lose packets. Then the
  search takes longer. If it cannot be sure, it says that it is not complete.
* The answers are as large as the probes. If they do not fit on the way back and get lost,
  the result is the limit of that way.
* If the destination does not answer pings at all, there is no result.
* `source`, `instance` and `family` work as usual.
* What the router itself remembers about the path does not count. It remembers the
  reports during the search for IPv6, and for IPv4 if another ping, trace or check of a
  gateway runs at the same time.

## Measure the throughput

`request speed-test` measures how much fits through a line, a tunnel or a limit. The other
side needs iperf3 as a server: `iperf3 -s`.

```
admin@edge1> request speed-test 192.0.2.10 bidirectional duration 2
Testing 192.0.2.10 port 5201 with TCP for 2 seconds
Seconds         Sent     Received  Retransmits
0-1      941.20 Mbps  938.70 Mbps  0
1-2      940.90 Mbps  939.10 Mbps  2
Total    941.00 Mbps  938.90 Mbps  2
```

| Option | |
|---|---|
| `reverse` | The other side sends. Without it, the router does |
| `bidirectional` | Both send at the same time |
| `duration`, `streams` | Up to 60 seconds and 8 connections; 10 and 1 by default |
| `udp bitrate 100m` | UDP at this rate, with the packets that were lost |
| `bitrate` | Not faster than this, for all connections of a direction together |
| `port`, `source`, `vrf`, `family` | Where to, and from where |

* A test fills the line. Traffic of others loses packets meanwhile, and BGP sessions over a
  slow line may end. Use `bitrate` on lines in use.
* It measures the router as an end of connections, which is work for its processor. It can
  forward much more than that. To measure forwarding, test between two machines behind it.
* Only one test runs at a time. Ctrl-C ends it. Users need the class `operator`.

### Let others measure

The router can be the other side itself, for machines with iperf3 or for other routers:

```axion
system {
    services {
        speed-test {
            allow [ 192.0.2.0/24 2001:db8::/32 ];
        }
    }
}
```

They run `iperf3 -c <address of the router>` or `request speed-test`. `show speed-test`
has the last ten tests.

| Statement | |
|---|---|
| `allow` | Networks that may use it. Nobody else can, also if a filter or a disabled `control-plane` protection would let them. Needed, as anybody could fill the line otherwise |
| `port` | TCP and UDP port, 5201 by default. An `input` filter must let it pass, too |
| `max-duration` | Longer tests are refused. 60 seconds by default. Somebody who asks for less and does not stop is cut off up to half a minute later |
| `bitrate-limit` | Tests that ask for more are refused. One without a limit of its own ends after a few seconds if it is faster, so clients need `iperf3 -b` or `bitrate` |
| `routing-instance` | Where it can be reached. The default instance without it |

* Names and passwords of iperf3 are not supported.
* One test runs at a time. Others are told that the server is busy.
* Without the statement nothing runs.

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
that sends too much instead of all, and [memory.md](memory.md) tells how much a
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

## Take a router out of service

Before work on a router, a neighbor or an interface, move the traffic away while everything still
works. Then nothing is lost.

```
request maintenance start text "new fans" minutes 120
show maintenance                 until the traffic is gone
request maintenance shutdown     closes the sessions
request system reboot            or whatever there is to do
request maintenance stop
```

For a single BGP neighbor or `listen-range`, all of these take `neighbor` with the
address or prefix, and `vrf` if it is in a routing instance:

```
request maintenance start neighbor 192.0.2.1
request maintenance stop neighbor 192.0.2.1
```

`start` leaves all sessions up and changes the preference of routes:

* Routes that this router advertises get the community `graceful-shutdown` (RFC 8326).
  A neighbor that honors it sends its traffic another way.
* Routes that it receives get the local preference 0, also for the other routers of the AS.
  If the whole router is in maintenance, those from internal neighbors keep theirs, as they
  are the other way.
* A static [`backup`](static.md#backup-routes), or a default route from DHCP or router
  advertisements, only takes over from BGP once the sessions are closed: with `shutdown`, or with
  the restart of `drain`, which closes them by itself. Until then, traffic without another way in
  BGP stays where it is.

That happens after the normal policies, to routes that these accept. Policies of this
router that match on the local preference go on with the one from before, so that no other
routes are advertised than usual. The other routers of the AS only see the 0: if their
policies select routes by local preference, use communities for that instead.

If the whole router is in maintenance, it also leaves its [shared addresses](vrrp.md#maintenance)
to another router that is ready.

If your neighbors expect
something else, set [your own policies](bgp.md#maintenance) for it.

`show maintenance` has a line for each session. `Active` are the routes that are used
although any other would be preferred: there is no other way. They work until the
session is closed. `Input` and `Output` are the rates of the interface that the neighbor
is on. On a shared network, such as an exchange, that is the traffic of all neighbors
there.

`shutdown` asks before it closes sessions that are up. The neighbors get the text, if their
software can show it (RFC 9003), so it must not have more than 128 characters.

Maintenance is no part of the configuration. Commits do not end it, and it survives
a reboot: the sessions stay closed until `stop`, or until the minutes are over. `start`
again sets another text and end. The login message shows that a router is in
maintenance, and so does the metric `axion_maintenance`. It has the neighbors, also those of an
interface; `axion_maintenance_interface` has the interfaces with their units and tunnels, and
`axion_maintenance_gateway` the gateways of static routes over them.

Good to know:

* Static routes are only moved for an interface. What others send here because of their own
  static routes is never moved.
* A neighbor that cannot send its routes again (RFC 2918) would need a new session for another
  local preference. Its routes keep theirs, and `show maintenance` says so. If it only connects
  during the maintenance, its session starts again at the end.
* If you are logged in over the router's own BGP routes, `shutdown` may cut you off. With
  `minutes`, the router comes back by itself. After a reboot with a wrong clock, that takes at
  most as long again. A clock that is ahead ends it early.

### An interface

Before work on a cable, a card or the switch behind it, take the interface out of service with
everything that runs over it:

```
request maintenance start interface eth0 text "new cable"
show maintenance
request maintenance shutdown interface eth0
request maintenance stop interface eth0
```

* **Units and tunnels** of the interface belong to it. A tunnel does if its `local-address` is an
  address of the interface, or its `local-interface` is the interface. Without them, or with an
  address on `dum0`, its packets can take any way, and it does not belong to one interface.
* **BGP sessions** are drained and closed like those of a single neighbor if the neighbor is
  directly connected: its address is in a network of the interface, or it is link-local there.
  Neighbors behind another router do not belong to the interface, and neither do those of
  which only a static route or `allowed-ips` says where they are.
* A **`listen-range`** belongs to it if all of the range is in a network of the interface. A
  link-local range is for all interfaces, so it never does, and neither does one of which a part is
  in a smaller network of another interface.
* If several interfaces have the same network, its neighbors and gateways belong to each of them.
  Those with `disable` do not count.
* **Shared addresses** on it go to [another router](vrrp.md#maintenance) that is ready.
* **Static routes** over it come behind all others to the same prefix, as if the gateway did
  not answer. So a `backup` or a route from BGP takes over. Without one that works, the route
  stays in use, also if there is a backup with `discard` or `reject`. Of several next hops, the
  others take all of the traffic while they work. Other routers of the AS get these routes with the
  local preference 0.
* A route from BGP whose next hop is only reachable through such a static route takes its place if
  it is to the same prefix, and then leads nowhere.
* **Default routes from DHCP and router advertisements** over it come behind a static `backup` over
  another interface. Without one that works, they stay in use.

The interface itself stays up with its addresses, also after `shutdown`, so logins over it go on
working. `show maintenance` has its traffic in both directions, with that of its units:

```
Interface eth0, draining
  Since:   2027-01-02 09:14:31 UTC, 2m10s
  Text:    new cable
  Input:   12.1 kbps
  Output:  8.40 kbps
  Neighbor   State        Active  Advertised      Input     Output  Interface
  192.0.2.1  Established       0          12  12.1 kbps  8.40 kbps  eth0
```

Not moved is the traffic of hosts on the interface that have this router as their only gateway.

A bridge belongs to an interface if all of its members do, such as units and VXLAN tunnels. If it
also has others, `start` refuses, as the bridge goes on without the interface.

Members of bundles and bridges cannot be in maintenance, only the whole `bond0` or `bridge0`. Linux
turns a card off when it leaves a bundle, before the other side knows. What is on its way is lost,
as if the cable was pulled.

### Restart without loss

`drain` does all of it for a restart, also after an [upgrade](#upgrade):

```
request system reboot drain text "new kernel"
show maintenance
```

1. Traffic is moved away as with `request maintenance start`.
2. Once it is gone, the sessions are closed and the machine restarts. It is gone when no
   interface had more than 1 Mbit/s in any direction for 30 seconds.
3. After the start the sessions come up, but the other routers still prefer other ways.
4. Once the routes are there, the router returns to service. They are there when all
   sessions from before had at least 90 % of their routes for 30 seconds.

It waits for the traffic for up to 10 minutes, and as long for the routes, counted from
the start of the router. `minutes` sets another time. When that is over, it goes on
anyway: with traffic that has no other way, or without the routes that are missing. The
log says which of the two it was, each time.

`show maintenance` shows the rate of the busiest interface before the restart. After it,
there is how the first wait has ended, and how many sessions and routes are back:

```
Router, returning to service
  Since:      2027-01-02 09:14:31, 2m10s
  Until:      2027-01-02 09:26:02
  Text:       new kernel
  Restarted:  after the traffic was gone
  Sessions:   3, before 4
  Routes:     1,204,331, before 1,310,022
```

`request maintenance stop` cancels the restart while the traffic is moved away, and returns to
service at once after it. While the machine is going down, it is refused.

If the machine restarts for another reason meanwhile, such as a power failure, it returns to
service in the same way and does not restart again. If it cannot restart, or still runs
after two minutes, it returns to service as well.

Traffic that reaches the router over static routes, or a shared address that no other router
takes, is not moved before the restart. It counts for the 1 Mbit/s.

## Upgrade

The configuration stays, and the previous version remains on the disk. Routing stops
while the router restarts, so choose the time or see
[Install now, boot later](#install-now-boot-later).

**1. Install the new image.** It is the file `axion-<version>.img`, not the ISO. From your
computer, over SSH:

```
ssh admin@edge1 'request system software add -' < axion-1.5.0.img
```

Or on the router, which downloads it from a web server:

```
admin@edge1> request system software add https://example.net/axion-1.5.0.img
```

**2. Restart.** What runs does not change before that:

```
admin@edge1> request system reboot
```

To move traffic away first, use `request system reboot drain` instead, see
[Upgrade without loss](#upgrade-without-loss).

The boot menu on the console shows the version in each slot and which one starts:

```
*Axion 1.5.0 (slot b)
 Axion 1.4.0 (slot a)
 Recovery: Axion 1.5.0 (slot b) without its configuration
```

**3. Check it.** After a minute, log in again:

```
admin@edge1> show system version
admin@edge1> show system software
admin@edge1> show bgp summary
```

**If something is wrong,** go back to the version before:

```
admin@edge1> request system software rollback
admin@edge1> request system reboot
```

If the new version does not start at all, the router goes back by itself after the next
start. Without a login, select the other slot in the boot menu.

A container is upgraded with a new [container image](containers.md) instead.

### Upgrade without loss

The first command returns once the image is on the disk and verified. Nothing has changed until
then, and if the image is refused, `&&` keeps the second one from running:

```
ssh admin@edge1 'request system software add -' < axion-1.5.0.img &&
ssh admin@edge1 'request system reboot drain text "version 1.5.0"'
```

The router [moves its traffic away, restarts, and returns to service](#restart-without-loss).
For several routers, wait until `show maintenance` of one says `None.` before the next.

* The new version is [judged](#where-images-come-from) as after any other restart. Missing
  routes do not count against it.
* The router does not return to service before the new version has proved itself. If that
  fails, it restarts with the previous version, still without traffic, and then
  returns to service. The time for the routes begins again.
* `request system software rollback` with the same restart goes back without loss.
* An older version that knows nothing of `drain` returns to service at the end of the time.

With the [API](api.md), it is `PUT /v1/system/software` or `POST /v1/system/software/fetch`,
and then `POST /v1/maintenance/restart`.

### Where images come from

There are two slots. An upgrade goes to the unused one and is tried once.

| Source | |
|---|---|
| `https://...` | The certificate is checked |
| `http://... sha256 <checksum>` | Only with a checksum |
| `-` | Standard input, as in step 1; `sha256 <checksum>` is possible |

Only super-users can change images. Downloads from the router itself and from link-local
addresses are refused.

However it arrives, an image is only accepted with a valid signature of a key
that this system trusts: the one it was built with, or the one in reserve. What is installed on the disk is read back and
checked again.

To check for yourself, compare the SHA-256 checksum with the one that was
published with the image (`axion-<version>.sha256`):

```
admin@edge1> request system software add https://example.net/axion.img sha256 <checksum>
admin@edge1> show system software
Slot  State             Version  Built                    SHA-256
a     running, default  1.4      2026-11-02 10:12:44 UTC  5f0c7f2be91d…
b     next boot         1.5      2026-12-30 03:32:10 UTC  91ae0417c6b8…
```

`show system software b` has the whole checksum, as sha256sum prints it for the file.

* With `sha256`, an image with any other checksum is refused.
* `show system software` reads both slots each time, the running one too, and
  checks signature and content again. A damaged slot is reported.
* MD5 and SHA-1 are not offered: files with the same checksum can be made on
  purpose, so they prove nothing.
* An ISO has a checksum of its own in the same file. Check it before you boot it.
* A checksum from the same place as the file only shows that the download is complete. See
  [Check where a file was built](#check-where-a-file-was-built) for more.

After the reboot the new version must apply the configuration and reach BIRD;
then it becomes the default. If it does not, or crashes, or the power fails,
the machine is back in the old version after the next start.

```
show system version                     what runs: axion, BIRD, kernel, image
show system software                    versions and checksums in both slots
show system software b                  one of them, and what is wrong with it
request system software rollback        boot the other one next time
```

### Check where a file was built

GitHub attests for each file of a release, and for the container image, which workflow has built
it. To check that, you need [gh](https://cli.github.com), the command line of GitHub, version 2.102
or newer, as older ones check less strictly, and any account there (`gh auth login`). On your
computer, not on the router:

```sh
VERSION=1.5.0
gh attestation verify "axion-$VERSION.img" --repo routedbits/axion \
  --signer-workflow routedbits/axion/.github/workflows/release.yml \
  --source-ref "refs/tags/v$VERSION"
```

The command fails if anything of this is not true. It works the same for all other files of the
release, except for the list of checksums and the *Source code* archives, which GitHub adds
itself. For the image in the registry, give its name instead of a file:

```sh
gh attestation verify "oci://ghcr.io/routedbits/axion:$VERSION" --repo routedbits/axion \
  --signer-workflow routedbits/axion/.github/workflows/release.yml \
  --source-ref "refs/tags/v$VERSION"
```

A tag such as `1.5.0` can be moved to another image later. To run exactly what you have checked,
name the image by the digest that the command prints:
`ghcr.io/routedbits/axion@sha256:...`.

| | |
|---|---|
| It proves | The file is, bit by bit, one that the release workflow of this repository has made on GitHub, from the source with this tag. If somebody replaces a file of the release afterwards, the check fails |
| It does not prove | That the source is good or without bugs, or that the tools of the build are honest. Whoever may push to the repository can also change the workflow, and get an attestation for anything. You also have to trust GitHub, which runs the build and vouches for it |

* Releases from before this was introduced, and images that you build yourself, have no attestation.
* The router does not look at it. It checks the signature of the image, which is made with
  a key of its own and needs no internet.

### Install now, boot later

With `stage`, an image is installed and checked, but restarts go on with the
running version until you select the other slot:

```
request system software add https://example.net/axion.img stage
request system software boot b          when the time has come
request system reboot
```

* `boot` takes `a` or `b`. Selecting the running slot takes back what an upgrade
  or `boot` has selected, as long as you have not restarted.
* Whatever way the other slot is selected, it is tried once and becomes the
  default only if it works.
* A new image replaces a staged one: there is only one unused slot. It also
  replaces the previous version, so there is nothing to roll back to until the
  new one runs.

## Recovery

| Problem | |
|---|---|
| Locked out by a commit | It undoes itself if you used `commit confirmed`. Otherwise use the console: `rollback 1`, `commit` |
| Password lost | Select *Recovery* in the boot menu: the system starts without the configuration and without a login. `configure`, `rollback 0`, set a new password, `commit` |
| Version does not work | Select the other slot in the boot menu |

Whoever reaches the console and the boot menu controls the router. Protect the
account at your provider.

## Backup

```sh
ssh admin@edge1 show configuration > edge1.conf
```

As super-user this contains secrets. To restore it:

```sh
(echo configure; echo load replace; cat edge1.conf; echo .; echo commit confirmed 5) | ssh admin@edge1
```
