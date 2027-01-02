# QoS

When a line is full, something has to wait. QoS decides what: calls go on without gaps
while a backup takes what is left.
All statements are in the reference, under
[class-of-service](reference/configuration.md#class-of-service),
[firewall](reference/configuration.md#firewall) for marks and
[interfaces](reference/configuration.md#interfaces) for shaping.

**It does not make a line faster**, and it does nothing while there is room for everything.

* [How it works](#how-it-works): marks, queues, classes
* [Setting marks](#setting-marks): with filters
* [Examples](#examples): a line with calls, VLANs, WireGuard, limits
* [Classes with rates of their own](#classes-with-rates-of-their-own): a share for each
* [Does it work?](#does-it-work): counters, and what they mean
* [Common marks](#common-marks): names and numbers

## How it works

1. A packet gets a **mark** (DSCP), from whoever sent it or from a
   [filter](firewall.md#filters) of this router.
2. `shaping-rate` on the interface that it leaves through makes the **queue** wait here, and
   not in a device of the provider.
3. The queue puts packets into four **classes** by their mark, and each class gets its part
   of the rate.

| Class | Marks | For | Part when all want more |
|---|---|---|---|
| `voice` | `ef` `va` `cs4` `cs5` `cs6` `cs7` | Calls, routing protocols | 25 % |
| `video` | `af21`-`af43` `cs2` `cs3` | Conferences, streaming | 50 % |
| `normal` | `cs0`, and all others | Everything else | 19 % |
| `background` | `cs1` `le` | Backups, updates | 6 % |

* As long as `voice` and `video` stay below their part, their packets hardly wait.
* What a class does not need goes to the others, so each can have the whole line if nobody
  else wants it. But nobody can stop the others by marking everything as `ef`.
* Within a class, hosts and connections share the rate fairly. With [source NAT](nat.md),
  all hosts inside look like one towards the internet, and only connections share.
* **BGP and BFD of this router are always in `voice`**, whatever a filter says. If they go
  through a tunnel, see [there](#through-a-wireguard-tunnel).
* If these classes do not fit, make [your own](#classes-with-rates-of-their-own), with a rate
  for each.
* Nothing of this happens without `shaping-rate`. Marks are still set, for the next router.

Set `shaping-rate` a little below what the line can do, such as 95 %. If it is higher, the
queue is in the device of the provider, and the classes have no effect.

## Setting marks

Marks are set by terms of a filter:

* `then dscp ef` marks the packet and goes on with the next term. Together with `accept`, it
  is done.
* `from dscp ef` matches a mark, also one that a term before it has set.
* `dscp cs0` removes a mark.
* Use `forward` for traffic that passes through, and `output` for that of the router itself.
* **Such a filter needs `default-action accept`**, or a term that accepts the rest.
  Otherwise, it discards what it does not mention.

Without such a term, marks stay as they came, and the queue believes them.

## Examples

### Internet line with calls and backups

The line can send 100 Mbit/s. Calls and video conferences hardly wait. The backup gets little
more than what is left.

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

Look up the ports of your phones and programs. These are common ones for SIP and RTP, and
for conferences. `conferences` comes first because some of its ports are also in the range of
`calls`.

### Different rates in each direction

`shaping-rate` limits what an interface sends. What comes from the internet leaves towards
the office, so that is where its queue has to be. This line has 50 Mbit/s down and 10 up:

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

Downloads have already used the line when they arrive. Dropping some of them makes their
senders slow down, which needs more distance: 90 % of the line, or less. It works for TCP
and the like, but not against a flood. With several interfaces towards the inside, each of
them has a limit of its own.

### Customers on VLANs

Each customer gets the rate that they pay for, and shares it fairly between their hosts:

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

This is what they receive. What they send leaves through another interface, together with
that of everybody else, so these limits do not apply to it. See [there](#limits-for-what-arrives).

### Trust marks of the own network only

Customers and peers may mark everything as important. This removes their marks, and keeps
those of `eth1`:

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
        term strangers {
            from interface [ eth0 eth2 ];
            then {
                dscp cs0;
                next-term;
            }
        }
    }
}
```

Terms after `strangers` can set marks again, or decide what may pass.

### Limits for what arrives

`shaping-rate` limits what an interface sends. What arrives can only be limited by dropping
it: `then maximum-rate` in a filter. This customer pays for 100 Mbit/s in both directions, and
one of their servers may send 10 Mbit/s of them:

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

* All packets of a term share its rate, IPv4 and IPv6 together. For a limit per customer, make
  a term for each.
* Without `accept`, what is below the rate goes on with the next term. Here, `customer` also
  counts what the server sends.
* What exceeds the rate is dropped, whatever its mark is. Where it is possible, a
  `shaping-rate` on the interface that it leaves through is better: packets wait instead.
* After a pause, as much as the rate allows in one second may come at once, and 128 KiB more.
* The rate counts IP packets without the headers of Ethernet, 14 bytes for each.
* `log` only logs what is below the rate.
* A `forward` filter does not see what is addressed to the router itself. In an `input` or
  `output` filter, the limit can also drop BGP, BFD and SSH. Accept those in a term before.

`show firewall forward` has what each term has let through and dropped:

```
admin@edge1> show firewall forward
Tracked connections: 812 of 262,144

Filter  Term       Action                       Packets     Bytes  Excess packets
LIMITS  server     next-term up to 10.00 Mbps    81,230  97.1 MiB           2,408
LIMITS  customer   accept up to 100.00 Mbps   1,234,567   1.5 GiB               0
LIMITS  (default)  accept                     2,345,678   2.9 GiB               -
```

`Excess` is what was over the rate and dropped.

### Through a WireGuard tunnel

Nobody can see into an encrypted packet, and WireGuard does not tell its mark: outside, calls
and backups look the same. Shape the tunnel itself, where they still have their own:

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

The rate has to leave room for the headers that the tunnel adds, 60 to 80 bytes for each
packet.

If other traffic uses the same line, `eth0` needs a `shaping-rate`, too. The filter `TUNNEL`
is for its queue: the whole tunnel is in `video` there, or else calls, BGP and BFD inside of
it would wait together with all normal traffic.

## Classes with rates of their own

`class-of-service` replaces the four classes of an interface. Here, a server always gets
30 Mbit/s of a line with 100, calls go first, and backups never take more than 20:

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
        term strangers {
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

| | |
|---|---|
| `dscp` | Marks of the packets in this class. They come from a filter, or from whoever sent them |
| `guaranteed-rate` | What the class gets whenever it needs it. If it is missing, 1 % of the `shaping-rate` |
| `maximum-rate` | What it never exceeds, even if the line is free. If it is missing, the `shaping-rate` |
| `priority` | `high`, `normal` or `low`: who gets first what others leave over. `normal` if it is missing |

* **Each class first gets its guaranteed rate.** What is left goes to the classes with the
  highest priority that want more, up to their maximum. Give a class with `priority high` a
  `maximum-rate`, or it can take all that is left.
* Packets with other marks, or none, are in the class `other`. To set its rates, make a class
  without `dscp`, of any name.
* **The router has a class of its own**, `control`, for the BGP, BFD, neighbor discovery and
  ARP that it sends itself. It goes first, gets 5 %, and never more than 25 %. Nobody else gets
  into it, whatever the mark: forwarded packets with `cs6` or `cs7` are in `other`, or in the
  class that has these marks.
* The guaranteed rates together can be up to 85 % of the `shaping-rate`.
* Within a class, connections share the rate fairly.
* An interface can have up to 8 classes. A card with classes also sees what its units send,
  and units can have their own in addition.
* What the router sends through a WireGuard tunnel is encrypted when it gets to the card, and
  is in `other` there, unless a class there has its mark.
* Below 100 Mbit/s, each class takes about 1 MB of memory, above that less.
* In a container on a host with an older Linux, such as 6.1, what units with two VLAN tags send
  is in `other` on the card. Make the classes on these units instead.
* A change of rates or priorities loses no packets. If classes are added, removed or renamed,
  or the `shaping-rate` crosses 100 Mbit/s, those that wait are lost and the counters start
  again.

`show interfaces` has the classes with their rates:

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

`Rate` is from the guaranteed to the maximum rate. `Packets` and `Bytes` are what was sent,
without those that were dropped.

## Does it work?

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

`Delay` is the average of the last packets that were sent. `Packets` and `Bytes` are all that came to the queue, also those that were dropped there.
Metrics have all but `Queued` per class, see `axion_interface_class_bytes_total`. `show
firewall forward` counts what each term has matched.

If a class has no effect:

| What you see | Reason |
|---|---|
| No classes at all | The interface has no `shaping-rate` |
| Nothing is dropped or queued although the line is full | `shaping-rate` is above what the line can do, or the full line is another one |
| All packets are in `normal`, or in `other` | No term has matched. Look at `show firewall forward`, and whether an earlier term accepts them |
| Calls are in `voice` and still bad | The other direction is full. It needs a queue, too |
| Right here, wrong at the next router | Providers often remove marks |

The queue for an interface works on one processor at a time. On fast lines, compare the
throughput with and without `shaping-rate`.

## Common marks

| Name | DSCP | Use |
|---|---|---|
| `cs0` | 0 | No mark |
| `le` | 1 | Less than normal: backups |
| `cs1` | 8 | The same, older |
| `af11` `af12` `af13` | 10 12 14 | Large transfers |
| `cs2` | 16 | Management |
| `af21` `af22` `af23` | 18 20 22 | Applications that somebody waits for |
| `cs3` | 24 | Television, signaling |
| `af31` `af32` `af33` | 26 28 30 | Streaming |
| `cs4` | 32 | Interactive video |
| `af41` `af42` `af43` | 34 36 38 | Conferences |
| `cs5` | 40 | Signaling of calls |
| `va` | 44 | Calls with admission control |
| `ef` | 46 | Calls |
| `cs6` | 48 | Routing protocols |
| `cs7` | 56 | Reserved for the network |
