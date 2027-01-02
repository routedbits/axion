# Firewall

The router protects itself without any configuration. Filters decide about everything else.
All statements are in the [reference](reference/configuration.md#firewall).

* [What is protected without any configuration](#what-is-protected-without-any-configuration): the router itself
* [Filters](#filters): terms, and where they apply
* [Source addresses that cannot be right](#source-addresses-that-cannot-be-right): drop forged packets
* [State](#state): counters, and what was dropped
* [Scans of your networks](#scans-of-your-networks): ARP, and addresses that nobody uses
* [Under attack](#under-attack): what helps

## What is protected without any configuration

Packets to the router itself pass the *control plane protection* before any
filter:

| Traffic | Treatment |
|---|---|
| BGP and BFD from configured neighbors and `listen-range` | Accepted without limit; for other services they are like everybody else |
| BGP and BFD from anyone else | Dropped |
| Connections that are open | Accepted |
| New connections to SSH, API, metrics | 20 per second and source, with IPv6 per /64 |
| ARP (IPv4) | 10000 requests and 10000 replies per second from each interface, and as many that are not broadcasts |
| ARP requests of the router itself, for hosts it has not heard of | 100 per second into each network, and 1000 at once |
| Neighbor discovery (IPv6) | 1000 questions and 1000 answers per second, dropped if they come from another network |
| Other ICMP | 200 per second |
| WireGuard | Accepted, it protects itself. Dropped if it comes from another routing instance than that of the tunnel |
| Questions to the [DNS servers](dns.md) of this router | 5000 per second |
| GRE and IPIP | Accepted from the `remote-address` of a tunnel, in its routing instance. If there is a tunnel, dropped from anyone else |
| L2TPv3 | Accepted from the `remote-address` of a session, with its `session-id` and in its routing instance. If there is a session, dropped from anyone else |
| VXLAN | Accepted from each `remote-address`, with the `vni` and in the routing instance of the interface. Dropped from anyone else who sends to its port |
| Anything else | 2000 per second |

It adapts as you add neighbors and services. Change the limits under
`firewall control-plane`, or turn it off with `control-plane disable`. If you
have your own DNS name for a neighbor that changes its address, there is no way
around a `listen-range`.

**Packets between the members of a bridge are not filtered**, only those that the router
routes. See [Bridges](bridges.md#bridges).

**Traffic that passes through the router is not affected.** It is forwarded unless
a `forward` filter of yours stops it. It is not tracked as
connections unless a `forward` filter uses `state` or a [NAT](nat.md) rule is about it: a flood of new connections
cannot fill a table that is not used.

If a WireGuard tunnel has a `routing-instance`, the router tracks its own connections even
with `control-plane disable`, to keep the instances apart.

## Filters

There are three places for a filter: `input` (to the router), `forward`
(through it) and `output` (from it). A place without a filter accepts
everything.

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.10/24;
        }
    }
    eth1 {
        family inet {
            address 203.0.113.1/24;
        }
    }
}
system {
    login {
        user admin {
            class super-user;
            authentication {
                plain-text-password "correct horse battery";
            }
        }
    }
    services {
        ssh {
            enable;
            allow-passwords;
        }
    }
}
policy-options {
    prefix-list ADMINS {
        prefix [ 198.51.100.0/24 2001:db8:77::/48 ];
    }
}
firewall {
    input TO-ROUTER;
    forward CUSTOMERS;
    control-plane {
        icmp-rate 100;
    }
    filter TO-ROUTER {
        term management {
            from {
                source-prefix-list ADMINS;
                protocol tcp;
                destination-port [ 22 8443 ];
            }
            then accept;
        }
        term no-management {
            from {
                protocol tcp;
                destination-port [ 22 8443 9100 ];
            }
            then discard;
        }
        term rest {
            then accept;
        }
    }
    filter CUSTOMERS {
        default-action accept;
        term spoofed {
            from {
                interface eth1;
                source-address 203.0.113.0/24;
            }
            then accept;
        }
        term not-ours {
            from interface eth1;
            then {
                log;
                discard;
            }
        }
        term smtp {
            from {
                interface eth1;
                protocol tcp;
                destination-port 25;
            }
            then reject;
        }
    }
}
```

* Terms are tried in order; the first `accept`, `discard` or `reject` decides.
  A term with only `log`, or with `next-term`, decides nothing.
* Every term and the default action count packets, see [State](#state).
* Conditions in `from` must all match; several values of one are alternatives.
* What no term decides is discarded, unless `default-action` says otherwise.
* `limit 100` matches at most 100 packets per second. Accept with a limit, then
  discard the rest in the next term.
* `then maximum-rate 50m` drops what exceeds 50 Mbit/s, of all packets of the term together,
  see [QoS](qos.md#limits-for-what-arrives).
* `clamp-mss wg0` adapts TCP connections to a tunnel.
* `dscp` matches and sets the mark for the importance of a packet, see [QoS](qos.md).

A stateful filter, for a network that only makes outgoing connections:

```axion
interfaces {
    eth1 {
        family inet {
            address 203.0.113.1/24;
        }
    }
}
firewall {
    forward STATEFUL;
    filter STATEFUL {
        term known {
            from state [ established related ];
            then accept;
        }
        term outgoing {
            from {
                interface eth1;
                state new;
            }
            then accept;
        }
        term rest {
            then discard;
        }
    }
}
```

Do not do this on a router with asymmetric paths, such as two transits: it
never sees one half of the connections.

**An input filter that discards by default** must accept what the router needs:
`state [ established related ]`, `protocol [ icmp icmpv6 ]` (IPv6 does not work
without), BGP from your neighbors, SSH and the API, and with DHCPv6 UDP from
port 547 to 546. Commit it with `commit confirmed`.

## Source addresses that cannot be right

A customer should only send packets from addresses that are theirs. Otherwise they can
attack others in somebody else's name (BCP 38 and 84). The routing table knows which
addresses these are:

```axion
interfaces {
    eth1 {
        description "Customer with one connection";
        family inet {
            address 203.0.113.1/24;
        }
        family inet6 {
            address 2001:db8:1::1/64;
        }
    }
    eth2 {
        description "Customer with a second provider";
        family inet {
            address 198.51.100.1/24;
        }
    }
}
firewall {
    source-check {
        interface eth1 {
            inet strict;
            inet6 strict;
        }
        interface eth2 {
            inet loose;
        }
    }
}
```

| Mode | A packet passes if | For |
|---|---|---|
| `strict` | the best route to its source leaves through this interface | Customers with one connection |
| `loose` | there is any route to its source | Customers and peers with several connections |

* It is off by default. **`strict` drops good packets if they come in on another path than
  the way back**, such as from a customer who has a second provider. Do not use it
  towards transits.
* If the way back is shared between several interfaces, `strict` accepts all of them with
  IPv4, and with IPv6 in the images. In a container on an older kernel it may not: use
  `loose` there.
* **A default route is a route.** With one, `loose` only drops what is routed to
  `discard`. This includes the one that Docker gives to a container. With a full table and without a default route, it drops all addresses that
  nobody announces.
* Both modes drop packets *from* prefixes that are routed to `discard`, and those that
  pretend to come from the router itself.
* In a routing instance, only its own routes count.
* Only routes in the kernel count. What `forwarding-table export` keeps out of it does not.
* Each unit has to be listed, such as `eth2.100`: `eth2` alone is only for packets without
  a VLAN. A family that is not mentioned is not checked.
* It concerns all packets that arrive, also those to the router itself. IPv6
  link-local addresses, neighbor discovery and DHCP go on working.

Commit it with `commit confirmed`, and look at `show firewall source-check`.

## State

```
show firewall                 all filters: terms in their order, packets and bytes
show firewall input           only the filter used there; also forward and output
show firewall control-plane   what the protection of the router has dropped
show firewall source-check    what was dropped for its source address, per interface
show firewall filter NAME     one filter, also if it is not in use
show firewall rules           what the kernel has, in nftables language (super-user)
monitor firewall              packet rates, live; takes input, filter NAME and so on
show log source firewall      packets of terms with "log"
```

```
admin@edge1> show firewall input
Tracked connections: 812 of 262,144

Filter     Term           Action   Packets     Bytes  Place
TO-ROUTER  management     accept     8,112   1.1 MiB  input
TO-ROUTER  no-management  discard       94   5.4 KiB  input
TO-ROUTER  rest           accept   204,331  61.2 MiB  input
TO-ROUTER  (default)      discard        0       0 B  input
```

`(default)` is what no term has decided on. A filter that is used in two places counts
both together. A commit that changes the firewall sets all counters to
zero, except those of ARP.

## Scans of your networks

Public networks are scanned all the time. For each address that nobody uses, the router asks
with ARP or neighbor discovery for three seconds, and remembers that it does. While its table is
full, hosts that exist are found late.

So that nobody can make the router fill a network with broadcasts, it only sends 100 ARP requests
per second into each network for hosts that it has not heard of. Change that with
`firewall control-plane arp-query-rate`. Who has sent anything with ARP is known for six hours,
up to 16384 hosts, and requests for them are not limited. Most hosts ask for their router first.
One that has not sent anything for so long may be found late during a scan. `show firewall` counts the requests that were not
sent as `arp-for-unknown-hosts`. There is no such limit with IPv6, where questions are
multicasts that reach few hosts.

The table grows with the memory: 4096 addresses each for IPv4 and IPv6 with up to 256 MB, 16384
with 1 GB and 65536 with 4 GB. In a container, it is the one of the host. `show neighbors` has
what is in it.

If you use only a part of a network, configure only that part on the interface, and discard the
rest. Scans of the rest then end in the router, without a question and without an entry:

```axion
interfaces {
    eth1 {
        family inet {
            address 203.0.113.1/26;
        }
    }
}
routing-options {
    static {
        203.0.113.0/24 {
            discard;
        }
    }
}
```

The route with the longer prefix wins, so hosts in `203.0.113.0/26` are reached as before. This
matters most with IPv6: a /64 has more addresses than any table. A `forward` filter that only
lets in packets for addresses in use has the same effect.

## Under attack

Filters stop packets that arrive. They cannot help once the line to the VM is
full. What does:

1. `monitor interfaces` and `monitor traffic eth0` show what arrives.
2. Announce the attacked address with the blackhole community of your transit:
   a static route `203.0.113.66/32 { discard; }` and an export term for it that
   adds the community (`65535:666` for many).
3. For what still arrives, a term with `discard` in `forward`.

Your customers can ask you for the same, if your policy allows it:
[Honor blackhole requests from a neighbor](policy.md#honor-blackhole-requests-from-a-neighbor).
