# Quality of service

Quality of service (QoS) controls which traffic is sent first when a connection is saturated, for
example voice before backups. It has no effect while there is free bandwidth, and does not increase
the bandwidth. All statements are in the reference, under
[class-of-service](reference/configuration.md#class-of-service),
[firewall](reference/configuration.md#firewall) for marking, and
[interfaces](reference/configuration.md#interfaces) for shaping.

* [Traffic shaping](#traffic-shaping): limit what an interface sends
* [Default traffic classes](#default-traffic-classes): four classes by DSCP
* [DSCP marking](#dscp-marking): classify traffic with filters
* [Examples](#examples): voice, customers, tunnels
* [Policing](#policing): limit what arrives
* [Custom traffic classes](#custom-traffic-classes): guaranteed and maximum rates
* [Verification](#verification): counters and common problems
* [DSCP values](#dscp-values): names and numbers

QoS works in three steps:

1. Packets have a DSCP value, set by the sender or by a [firewall
   filter](firewall.md#firewall-filters) of this router.
2. `shaping-rate` on the outgoing interface creates a queue in the router, instead of in a device
   of the provider.
3. The queue assigns packets to traffic classes by their DSCP value, and each class receives its
   share of the rate.

## Traffic shaping

`shaping-rate` limits the transmit rate of an interface:

```axion
interfaces {
    eth0 {
        description "Internet, 100 Mbit/s upstream";
        shaping-rate 95m;
        family inet {
            address 192.0.2.2/30;
        }
    }
}
```

* Set the rate slightly below the capacity of the connection, for example to 95 %. If it is higher,
  packets queue in the device of the provider, and the traffic classes have no effect.
* The queue ([CAKE](https://man7.org/linux/man-pages/man8/tc-cake.8.html)) shares the rate fairly
  between hosts and connections, and keeps the delay low.
* Without `shaping-rate`, there are no traffic classes on the interface. DSCP values are still set
  for the next router.
* Received traffic cannot be shaped. See [Different rates in each
  direction](#different-rates-in-each-direction) and [Policing](#policing).
* The queue of an interface uses one processor at a time. On fast connections, compare the
  throughput with and without `shaping-rate`.

## Default traffic classes

| Class | DSCP values | Use | Share under load |
|---|---|---|---|
| `voice` | `ef` `va` `cs4` `cs5` `cs6` `cs7` | Calls, routing protocols | 25 % |
| `video` | `af21`-`af43` `cs2` `cs3` | Conferences, streaming | 50 % |
| `normal` | `cs0`, and all others | Everything else | 19 % |
| `background` | `cs1` `le` | Backups, updates | 6 % |

* While `voice` and `video` stay below their share, their packets have almost no delay.
* Unused bandwidth is available to the other classes, so each class can use the full rate. A sender
  that marks all packets as `ef` cannot block the other classes.
* Within a class, hosts and connections share the rate fairly. With [source NAT](nat.md), all
  internal hosts appear as one toward the internet, so only connections share.
* **BGP and BFD of this router always use `voice`**, regardless of filters. For sessions through a
  tunnel, see [WireGuard tunnel](#wireguard-tunnel).

To define other classes and rates, see [Custom traffic classes](#custom-traffic-classes).

## DSCP marking

Terms of a firewall filter match and set the DSCP value:

| Statement | Effect |
|---|---|
| `then dscp ef` | Set the value, and continue with the next term. Add `accept` to end the evaluation |
| `from dscp ef` | Match a value, including one that an earlier term has set |
| `then dscp cs0` | Remove the marking |

Use `forward` for transit traffic, and `output` for traffic of the router itself. **Set
`default-action accept` in such a filter**, or add a term that accepts the rest. Otherwise, the
filter discards all traffic that it does not mention.

Without marking, packets keep the value that they arrived with, and the queue trusts it. See [Trust
boundaries](#trust-boundaries).

## Examples

### Internet connection with voice and backups

A connection with 100 Mbit/s upstream. Calls and video conferences have priority, and backups use
what is left:

```axion
interfaces {
    eth0 {
        description "Internet";
        shaping-rate 95m;
        family inet {
            address 192.0.2.2/30;
        }
    }
    eth1 {
        description "Office";
        family inet {
            address 203.0.113.1/24;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 192.0.2.1;
        }
    }
}
firewall {
    forward QOS;
    filter QOS {
        default-action accept;
        term conferences {
            from {
                protocol udp;
                destination-port [ 3478-3481 8801-8810 19302-19309 ];
            }
            then {
                dscp af41;
                accept;
            }
        }
        term calls {
            from {
                protocol udp;
                destination-port [ 5060 16384-32767 ];
            }
            then {
                dscp ef;
                accept;
            }
        }
        term backup {
            from source-address 203.0.113.20/32;
            then {
                dscp cs1;
                accept;
            }
        }
    }
}
```

Adapt the ports to your telephones and applications. These are common ports for SIP, RTP, and
conferences. `conferences` comes first, because some of its ports are also in the range of `calls`.

### Different rates in each direction

`shaping-rate` limits what an interface sends. Downloads leave the router toward the office, so
their queue belongs on the internal interface. This connection has 50 Mbit/s downstream and 10
Mbit/s upstream:

```axion
interfaces {
    eth0 {
        description "Internet";
        shaping-rate 9500k;
        family inet {
            dhcp;
        }
    }
    eth1 {
        description "Office";
        shaping-rate 45m;
        family inet {
            address 203.0.113.1/24;
        }
    }
}
```

Downloads have already used the connection when they arrive. Dropped packets cause their senders to
slow down, which requires a larger margin: use 90 % of the downstream rate or less. This works for
TCP and similar protocols, but not against a flood. With several internal interfaces, each has its
own limit.

### Customers on VLANs

Each customer receives the rate of their contract, shared fairly between their hosts:

```axion
interfaces {
    eth1 {
        unit 100 {
            description "Customer A, 100 Mbit/s";
            vlan-id 100;
            shaping-rate 100m;
            family inet {
                address 198.51.100.1/30;
            }
        }
        unit 200 {
            description "Customer B, 20 Mbit/s";
            vlan-id 200;
            shaping-rate 20m;
            family inet {
                address 198.51.100.5/30;
            }
        }
    }
}
```

This limits the traffic to the customers. To limit the traffic from them, see
[Policing](#policing).

### Trust boundaries

Customers and peers can mark all their packets as important. This filter removes the DSCP values of
external traffic, and keeps those of the own network on `eth1`:

```axion
interfaces {
    eth0 {
        description "Transit";
        shaping-rate 950m;
        family inet {
            address 192.0.2.2/30;
        }
    }
    eth1 {
        description "Own servers and phones";
        family inet {
            address 203.0.113.1/25;
        }
    }
    eth2 {
        description "Customer";
        family inet {
            address 203.0.113.129/25;
        }
    }
}
firewall {
    forward QOS;
    filter QOS {
        default-action accept;
        term external {
            from interface [ eth0 eth2 ];
            then {
                dscp cs0;
                next-term;
            }
        }
    }
}
```

Later terms can set new values, or decide which traffic is allowed.

### WireGuard tunnel

The router cannot classify encrypted packets, and WireGuard does not copy the DSCP value to the
outer packet. Shape the tunnel interface, where the packets are not encrypted yet:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.2/30;
        }
    }
    eth1 {
        description "Head office";
        family inet {
            address 10.1.0.1/16;
        }
    }
    wg0 {
        description "Branch office with 50 Mbit/s";
        shaping-rate 45m;
        wireguard {
            listen-port 51820;
            private-key 8Ac9dPUbTqbCsh6oT8ixxn1zbsHvhoJi/GgqbtNqPGk=;
            peer BRANCH {
                public-key Qo0fFWAuemITB+nbRI3mvZbqmOPKoMHWZ5hW3PgrWnM=;
                endpoint 198.51.100.1:51820;
                allowed-ips 10.2.0.0/16;
            }
        }
        family inet {
            address 10.255.0.1/30;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 192.0.2.1;
        }
        10.2.0.0/16 {
            next-hop 10.255.0.2;
        }
    }
}
firewall {
    forward QOS;
    output TUNNEL;
    filter TUNNEL {
        default-action accept;
        term wireguard {
            from {
                protocol udp;
                source-port 51820;
            }
            then {
                dscp af41;
                accept;
            }
        }
    }
    filter QOS {
        default-action accept;
        term calls {
            from {
                out-interface wg0;
                protocol udp;
                destination-port [ 5060 16384-32767 ];
            }
            then {
                dscp ef;
                accept;
            }
        }
    }
}
```

Leave room in the rate for the tunnel headers, which add 60 to 80 bytes to each packet.

If other traffic shares the connection, configure a `shaping-rate` on `eth0` as well. The filter
`TUNNEL` applies to this queue: it assigns the whole tunnel to `video`. Otherwise, calls, BGP, and
BFD inside the tunnel would compete with all normal traffic.

## Policing

Policing limits received traffic by dropping packets above a rate, with `then maximum-rate` in a
filter. This customer has 100 Mbit/s in both directions, and one of their servers may send up to 10
Mbit/s of it:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.2/30;
        }
    }
    eth1 {
        description "Customer, 100 Mbit/s";
        shaping-rate 100m;
        family inet {
            address 203.0.113.1/24;
        }
    }
}
firewall {
    forward LIMITS;
    filter LIMITS {
        default-action accept;
        term server {
            from {
                interface eth1;
                source-address 203.0.113.20/32;
            }
            then maximum-rate 10m;
        }
        term customer {
            from interface eth1;
            then {
                maximum-rate 100m;
                accept;
            }
        }
    }
}
```

* All packets of a term share its rate, IPv4 and IPv6 together. For a limit per customer, use a
  term for each.
* Without `accept`, packets below the rate continue with the next term. In this example, `customer`
  also counts the traffic of the server.
* Packets above the rate are dropped regardless of their DSCP value. Where possible, use
  `shaping-rate` on the outgoing interface instead, because packets then wait in a queue.
* After a pause, a burst of up to one second at the configured rate plus 128 KiB is accepted.
* The rate counts IP packets without the 14 bytes of the Ethernet header.
* `log` only logs packets below the rate.
* A `forward` filter does not apply to packets that are addressed to the router. In an `input` or
  `output` filter, the limit can also drop BGP, BFD, and SSH. Accept those in an earlier term.

```
admin@edge1> show firewall forward
Tracked connections: 812 of 262,144

Filter  Term       Action                       Packets     Bytes  Excess packets
LIMITS  server     next-term up to 10.00 Mbps    81,230  97.1 MiB           2,408
LIMITS  customer   accept up to 100.00 Mbps   1,234,567   1.5 GiB               0
LIMITS  (default)  accept                     2,345,678   2.9 GiB               -
```

`Excess packets` counts the packets that were dropped because of the rate.

## Custom traffic classes

`class-of-service` replaces the four default classes of an interface. In this example, a server is
guaranteed 30 Mbit/s of a connection with 100 Mbit/s, calls have priority, and backups never use
more than 20 Mbit/s:

```axion
interfaces {
    eth0 {
        description "Internet";
        shaping-rate 95m;
        family inet {
            address 192.0.2.2/30;
        }
    }
    eth1 {
        family inet {
            address 203.0.113.1/24;
        }
    }
}
class-of-service {
    interface eth0 {
        class voice {
            dscp ef;
            guaranteed-rate 5m;
            maximum-rate 20m;
            priority high;
        }
        class server {
            dscp af21;
            guaranteed-rate 30m;
        }
        class backup {
            dscp [ cs1 le ];
            maximum-rate 20m;
            priority low;
        }
    }
}
firewall {
    forward QOS;
    filter QOS {
        default-action accept;
        term external {
            from interface eth0;
            then {
                dscp cs0;
                next-term;
            }
        }
        term calls {
            from {
                protocol udp;
                destination-port [ 5060 16384-32767 ];
            }
            then {
                dscp ef;
                accept;
            }
        }
        term server {
            from source-address 203.0.113.10/32;
            then {
                dscp af21;
                accept;
            }
        }
        term backup {
            from source-address 203.0.113.20/32;
            then {
                dscp cs1;
                accept;
            }
        }
    }
}
```

| Statement | Default | Meaning |
|---|---|---|
| `dscp` | | DSCP values of the packets in this class |
| `guaranteed-rate` | 1 % of the `shaping-rate` | Rate that the class receives whenever it needs it |
| `maximum-rate` | the `shaping-rate` | Rate that the class never exceeds |
| `priority` | `normal` | `high`, `normal`, or `low`: order in which classes receive unused bandwidth |

* **Each class first receives its guaranteed rate.** The remaining bandwidth goes to the classes
  with the highest priority, up to their maximum. Set a `maximum-rate` for classes with
  `priority high`, or they can use all of it.
* Packets that match no class use the class `other`. To configure its rates, define a class of any
  name without `dscp`.
* **The router uses a separate class `control`** for its own BGP, BFD, neighbor discovery, and ARP
  packets. It is served first, with a guaranteed rate of 5 % and a maximum of 25 %. Forwarded
  packets never use it: packets with `cs6` or `cs7` use `other`, or the class with these values.
* The guaranteed rates can add up to 85 % of the `shaping-rate`.
* An interface supports up to 8 classes. The classes of a port also apply to the traffic of its
  units. Units can have their own classes in addition.
* Packets that the router sends through a WireGuard tunnel are encrypted when they reach the port.
  There, they use `other`, unless a class matches their DSCP value.
* Each class uses about 1 MB of memory below 100 Mbit/s, and less above.
* In a container on a host with an older Linux kernel, such as 6.1, traffic of units with two VLAN
  tags uses `other` on the port. Configure the classes on these units instead.
* A change of rates or priorities does not drop packets. If you add, remove, or rename classes, or
  if the `shaping-rate` crosses 100 Mbit/s, queued packets are dropped and the counters restart.

## Verification

`show interfaces` displays the queue and the classes:

```
admin@edge1> show interfaces eth0
...
  Shaping:      95.00 Mbps, 3000 bytes queued, 312 packets dropped
  Class         Packets      Bytes  Dropped   Queued  Delay
  voice           8,112    1.5 MiB        0      0 B   90µs
  video               0        0 B        0      0 B     0s
  normal      1,234,567  941.9 MiB      312  2.9 KiB  4.2ms
  background          0        0 B        0      0 B     0s
```

With the default classes, `Packets` and `Bytes` include dropped packets, and `Delay` is the average
of the packets that were sent last. With custom classes, the output contains the guaranteed and
maximum rates, and the counters exclude dropped packets:

```
admin@edge1> show interfaces eth0
...
  Class    Rate            Packets      Bytes  Dropped    Queued
  control  4.75m-23.75m      8,112  812.4 KiB        0       0 B
  voice    5m-20m           51,210   10.1 MiB        0       0 B
  server   30m-95m       1,234,567    1.5 GiB      312   2.9 KiB
  backup   950k-20m        812,345    1.1 GiB    9,120  41.2 KiB
  other    950k-95m        456,789  312.5 MiB        0       0 B
```

`show firewall forward` counts the packets that each term has matched. The metrics, such as
`axion_interface_class_bytes_total`, contain all values per class except `Queued`.

| Symptom | Cause |
|---|---|
| No classes are displayed | The interface has no `shaping-rate` |
| No packets are queued or dropped although the connection is saturated | `shaping-rate` is higher than the capacity, or another connection is saturated |
| All packets are in `normal` or `other` | No term has matched. Check `show firewall forward`, and whether an earlier term accepts the packets |
| Calls are in `voice`, but the quality is poor | The other direction is saturated and needs its own queue |
| Correct on this router, but not on the next one | Providers often remove DSCP values |

## DSCP values

| Name | DSCP | Use |
|---|---|---|
| `cs0` | 0 | Best effort, no marking |
| `le` | 1 | Lower effort: backups |
| `cs1` | 8 | Background, older marking |
| `af11` `af12` `af13` | 10 12 14 | Large transfers |
| `cs2` | 16 | Management |
| `af21` `af22` `af23` | 18 20 22 | Interactive applications |
| `cs3` | 24 | Broadcast video, signaling |
| `af31` `af32` `af33` | 26 28 30 | Streaming |
| `cs4` | 32 | Interactive video |
| `af41` `af42` `af43` | 34 36 38 | Conferences |
| `cs5` | 40 | Call signaling |
| `va` | 44 | Voice with admission control |
| `ef` | 46 | Voice |
| `cs6` | 48 | Routing protocols |
| `cs7` | 56 | Network control |
