# sFlow

With sFlow, the router sends samples of packets to a collector, which shows the addresses,
networks, and protocols that use the bandwidth. Examples of collectors are
[Akvorado](https://github.com/akvorado/akvorado), ntopng, and pmacct. All statements are in the
[reference](reference/configuration.md#telemetry).

## Configuration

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

The router samples one of 1000 packets at random, and sends its first 128 bytes, its length, and
the interface. The collector extrapolates. The router also sends the interface counters every 30
seconds.

| Decision | Recommendation |
|---|---|
| Interfaces, with one uplink | Sample only the uplink, as in the example. This covers both directions |
| Interfaces, with several uplinks | Sample all interfaces with `direction incoming`, so that each packet counts once. Both directions, or a unit and its port together, count packets twice |
| `sample-rate` | 1000 up to about 1 Gbit/s, 10000 for 10 Gbit/s and more, 100 for slow connections. Large flows are accurate at any rate. Small ones may be missed |
| `agent-address` | Identifies the router at the collector. By default, the source address of the first connection to a collector, until the configuration changes |

Up to four collectors are supported. A collector can be in a [routing instance](vrf.md) with
`routing-instance mgmt`.

**Samples are not encrypted.** They show who communicates with whom, and contain the beginning of
unencrypted packets. On a WireGuard interface, this is the beginning of the data that the tunnel
protects. Use a management network or a tunnel to reach a remote collector.

## Verification

`show sflow` shows the sent samples, and the index that identifies each interface at the collector:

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

## Limitations and notes

* The router does not store flows, so an attack cannot exhaust its memory. It samples up to 5000
  packets per second. `Lost samples` counts the others, and the collector receives this number. If
  this happens continuously, increase `sample-rate`.
* Network cards and the kernel merge packets of a connection. A merged packet counts as one, so the
  number of bytes is correct, but the number of packets can be too low.
* The length is taken from the packet header. If a sender forges it, the error is at most a factor
  of two.
* Samples do not contain AS numbers or next hops. Collectors add them from a BGP session or a
  database.
