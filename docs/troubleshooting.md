# Troubleshooting

| Question | Command |
|---|---|
| Is the host reachable? | `ping 192.0.2.1`, `ping 2001:db8::1 source 2001:db8:ffff::1` |
| Where do packets get lost? | `mtr 1.1.1.1`, with names and AS numbers; `×` in the history is a lost packet |
| Do only some connections suffer? | `mtr 192.0.2.1 paths 16`, see [below](#test-several-paths) |
| Which way do packets take? | `traceroute 1.1.1.1`, shown while it runs |
| Does the MTU fit? | `ping 192.0.2.1 path-mtu`, see [below](#find-the-path-mtu) |
| Which way does a packet go? | `show route 192.0.2.1`, or with a name: `show route www.example.com` |
| Why is a session down? | `show bgp neighbor 192.0.2.1`, `show log source bird match 192.0.2.1` |
| How much does the line carry? | `request speed-test 192.0.2.1`, see [below](speed-test.md) |
| Do packets arrive at all? | `monitor traffic eth0 filter "tcp port 179"` |
| Why is a route missing? | `show route filtered neighbor 192.0.2.1`, needs `keep-filtered` |
| Does the firewall drop it? | `show firewall`, see `control-plane` too |
| Is the router too slow? | `show system cpu`, see [below](system-health.md#when-the-router-is-busy) |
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
