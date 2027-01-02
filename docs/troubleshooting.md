# Troubleshooting

Diagnostic commands by symptom, and tools to examine a path. All commands accept `instance <name>`
for a [routing instance](vrf.md#commands), where applicable.

* [Symptoms and commands](#symptoms-and-commands): where to start
* [Ping, traceroute, and mtr](#ping-traceroute-and-mtr): reachability and path
* [Packet capture](#packet-capture): on the router, or in Wireshark
* [Multipath testing](#multipath-testing): find one faulty link of many
* [Path MTU](#path-mtu): find the largest packet that passes

## Symptoms and commands

| Symptom or question | Command |
|---|---|
| A host is not reachable | `ping 192.0.2.1`, `ping 2001:db8::1 source 2001:db8:ffff::1` |
| Which path do packets take? | `traceroute 203.0.113.80` |
| Packets are lost on the path | `mtr 203.0.113.80` |
| Only some connections have problems | `mtr 192.0.2.1 paths 16`, see [Multipath testing](#multipath-testing) |
| Connections establish and then hang | `ping 192.0.2.1 path-mtu`, see [Path MTU](#path-mtu) |
| Which route is used for a destination? | `show route 192.0.2.1`, or `show route www.example.com` |
| A route is missing | `show route filtered neighbor 192.0.2.1`, requires `keep-filtered`. See [Routes of a neighbor](bgp.md#routes-of-a-neighbor) |
| A route is present but not active | `show route 192.0.2.1 detail`, see [Best path selection](routes.md#best-path-selection) |
| A BGP session is down | `show bgp neighbor 192.0.2.1`, `show log source bird match 192.0.2.1`. See [BGP troubleshooting](bgp.md#troubleshooting) |
| Packets do not arrive | `monitor traffic eth0 filter "tcp port 179"` |
| The firewall might drop packets | `show firewall`, and `show firewall control-plane` |
| Throughput is low | `request speed-test 192.0.2.1`, see [Throughput tests](speed-test.md) |
| The router is slow | `show system cpu`, see [CPU usage](system-health.md#cpu-usage) |
| One processor is saturated | `show system cpu`, `show interfaces eth0 offload` |
| A cable or module might be faulty | `show interfaces eth0`, `show interfaces eth0 pluggables` |
| BGP is stopped without a reason in the configuration | `show system memory`, see [Memory protection](memory.md#memory-protection) |

## Ping, traceroute, and mtr

```
admin@edge1> ping 192.0.2.1 count 3
Probing 192.0.2.1 (192.0.2.1) with 56 bytes
64 bytes from 192.0.2.1: seq=1 ttl=64 time=0.13 ms
64 bytes from 192.0.2.1: seq=2 ttl=64 time=0.08 ms
64 bytes from 192.0.2.1: seq=3 ttl=64 time=0.09 ms
3 sent, 3 received, 0.0% loss; min/avg/max/stddev 0.08/0.10/0.13/0.02 ms, jitter 0.03 ms
```

`mtr` repeats a traceroute, and shows loss and delay for each hop, with names and AS numbers. In
its history, `×` marks a lost packet.

Routers that distribute traffic over several links keep each connection on one link. All probes of
one `traceroute` or `mtr` look like the same connection, so they use one path. The next run can use
a different one. `ping` behaves the same way with a `size` of at least 2.

`+1` after an address in `mtr` means that one more router has responded at this hop. Either the
path changed, a router distributes traffic per packet, or one router responds from several
addresses.

## Packet capture

```
monitor traffic eth0 filter "host 192.0.2.1 and tcp port 179"
monitor traffic eth0 count 100
```

To analyze packets in Wireshark, run this on your computer:

```sh
ssh admin@edge1 monitor traffic eth0 pcap | wireshark -k -i -
```

Packets are captured as they are on the wire: outgoing packets after source NAT.

## Multipath testing

Providers distribute traffic over several links by a hash of addresses and ports. If one link loses
packets, only some connections are affected, and a single ping often shows no problem. `mtr paths`
tests many flows at once. Each flow has a fixed source port, and therefore uses one path:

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

In this example, both flows through 198.51.100.5 lose packets, and the flows through 198.51.100.9
do not. The fault is likely at this hop, on the link to it, or behind it.

* `Lost` counts packets to the destination without a reply within one second. For a hop, it is the
  sum of the flows through it, and `Lossy` is the number of these flows with loss. Whether the hop
  itself replies is not considered.
* A faulty member of an aggregated link has no address of its own. In this case, only some of the
  flows through the same hops have loss.
* A few lost packets can affect a single flow by chance. Repeat the test with a higher `count`.
  Each test uses different source ports.
* The column `Note` appears if a router refused packets to the destination, with the reason.
* If the destination does not reply at all, the command reports this, and lists the hops without
  loss values.

| Option | Default | Range |
|---|---|---|
| `paths` | | 2 to 32 flows |
| `count` | 60 | Packets per flow, up to 1000 |
| `interval` | 1 second | At least 1 second. `count` times `interval` is limited to an hour |
| `port` | 443 | TCP port at the destination. The router only requests a connection and resets it, so the service is not affected. A closed port also works if it refuses connections |

The test first finds the hops of each flow, which takes about half a second per flow, and longer if
some hops do not reply. It sends at most 50 packets per second. `size` and `do-not-fragment` cannot
be used with `paths`. UDP and ICMP are not supported, because many destinations limit their replies
to about one packet per second, which looks like loss.

**Limits of the method:**

* Replies take their own path back. Loss on the return path looks the same, and can also depend on
  the flow.
* If all flows lose packets, the fault can be anywhere on their common path, or at the destination.
* A firewall on the path can reply in the name of the destination. The displayed path then ends
  there.
* A router that distributes traffic by addresses only sends all flows over the same link. This
  includes axion itself, if it has several equal routes to the destination.

## Path MTU

If small pings succeed but connections hang, a link on the path may have a smaller MTU without
reporting it. `path-mtu` finds the largest packet that reaches the destination:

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

To correct the problem, set this `mtu` on the interface, or limit the TCP segment size with
`firewall clamp-mss`. For tunnels, see [MTU and TCP MSS](tunnels.md#mtu-and-tcp-mss).

* Sizes are IP packets with all headers, like the `mtu` of an interface. The `size` of a normal
  ping is only the payload, which is 28 bytes smaller for IPv4 and 48 bytes smaller for IPv6.
* The search starts with the MTU of the interface, and ends if this size succeeds. If a router
  reports its MTU, this size and one byte more are tested. After 8 different reports, further
  reports are ignored.
* Without reports, the search takes a few seconds, and at most 30. A size is considered too large
  if 3 probes get no reply, and smaller probes directly after them do.
* If the destination limits its replies, or the path loses packets, the search takes longer. If the
  result is not certain, the command reports that it is incomplete.
* Replies have the same size as the probes. If they are lost on the return path, the result is the
  limit of that path.
* A destination that does not reply to pings gives no result.
* `source`, `instance`, and `family` are supported.
* MTU values that the router has stored for the path are ignored. During the search, it stores
  reports for IPv6, and for IPv4 if another ping, traceroute, or gateway check runs at the same
  time.
