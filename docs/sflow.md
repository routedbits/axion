# sFlow

With sFlow, the router sends samples of packets to a collector, which shows the addresses,
networks and protocols behind the traffic. Collectors are for example
[Akvorado](https://github.com/akvorado/akvorado), ntopng and pmacct.

```axion
interfaces {
    eth0 {
        description "Internet";
        family inet {
            address 192.0.2.2/30;
        }
    }
}
telemetry {
    sflow {
        sample-rate 1000;
        agent-address 192.0.2.2;
        collector flows {
            address 198.51.100.20;
        }
        interface eth0;
    }
}
```

One of 1000 packets, chosen at random, is sent: its first 128 bytes, its length and the
interface. The collector multiplies. Every 30 seconds, the counters of these interfaces
follow.

* **On a router with one uplink**, sample only that, as above. It sees what arrives and what
  leaves.
* **To see all traffic**, sample all interfaces with `direction incoming`. Each packet is then
  counted once. With both directions, or with a unit and the card below it, it would be counted
  twice.
* **The rate:** 1000 is good up to about 1 Gbit/s. Use 10000 for 10 Gbit/s and more, and 100
  for a slow line. Large flows are accurate with any rate, small ones may not be seen.
* `agent-address` is how the collector knows this router. Without it, this is the address that
  the first connection to a collector came from, until the configuration changes.
* A collector can be in a [routing instance](vrf.md): `routing-instance mgmt`. There can be up
  to four.

**The samples are not encrypted.** They show who talks to whom, and the beginning of what is
not encrypted itself. If you sample a WireGuard interface, this is the beginning of what the
tunnel protects. Use a network for management or a tunnel, if the collector is elsewhere.

`show sflow` tells what was sent, and by which number a collector knows an interface:

```
admin@edge1> show sflow
Agent address:  192.0.2.2
Lost samples:   0

Interface  Index    Rate  Samples
eth0           2  1/1000   81,234

Collector flows
  Instance:   default
  Address:    198.51.100.20:6343
  Datagrams:  13,539 sent, 0 failed
```

* Nothing is stored for each connection, so an attack does not use up the memory. At most
  5000 packets per second are sampled. The others are in `Lost samples`, and the collector
  learns their number. Use a higher `sample-rate` if this happens all the time.
* Network cards and the kernel join packets of one connection to large ones. They count as one
  packet, so the number of bytes is right, and the number of packets may be too low.
* The length is what the packet says. If that is a lie, it is at most wrong by a factor of two.
* Samples have no AS numbers and next hops. Collectors find them from a BGP session or a
  database.
* `telemetry` sends the rest: [logs](monitoring.md#logs) and [metrics](monitoring.md#metrics).
