# Firewall

The firewall consists of three parts: a control plane protection that is always active, stateless
and stateful filters that you configure, and source address validation. All statements are in the
[reference](reference/configuration.md#firewall).

* [Control plane protection](#control-plane-protection): default protection of the router
* [Firewall filters](#firewall-filters): terms, actions, management access
* [Stateful filter](#stateful-filter): allow outgoing connections only
* [Source address validation](#source-address-validation): drop spoofed packets
* [Verification](#verification): counters and logs
* [Address scans](#address-scans): ARP and neighbor table limits
* [DDoS mitigation](#ddos-mitigation): blackhole an address at your providers

## Control plane protection

Packets that are addressed to the router pass the control plane protection before any filter. It
requires no configuration, and adapts to the configured neighbors and services:

| Traffic | Treatment |
|---|---|
| BGP and BFD from configured neighbors and `listen-range` | Accepted without a limit. Other traffic of these neighbors has no exception |
| BGP and BFD from other sources | Dropped |
| Established connections | Accepted |
| New connections to SSH, API, metrics | 20 per second and source, for IPv6 per /64 |
| ARP (IPv4) | 10000 requests and 10000 replies per second from each interface, and the same number of unicast messages |
| ARP requests of the router for unknown hosts | 100 per second into each network, with a burst of 1000 |
| Neighbor discovery (IPv6) | 1000 solicitations and 1000 advertisements per second. Dropped if they come from another network |
| Other ICMP | 200 per second |
| [DNS servers](dns.md) of this router | 5000 packets per second |
| WireGuard | Accepted, because it authenticates its packets. Dropped if it arrives in another routing instance than that of the tunnel |
| GRE and IPIP | If a tunnel is configured, only accepted from its `remote-address`, in its routing instance |
| L2TPv3 | If a session is configured, only accepted from its `remote-address`, with its `session-id`, in its routing instance |
| VXLAN | Only accepted from each `remote-address`, with the `vni`, in the routing instance of the interface. Other packets to the port are dropped |
| Anything else | 2000 packets per second |

Change the limits under `firewall control-plane`, or disable the protection with
`control-plane disable`. If the address of a neighbor changes dynamically, use a `listen-range` in
BGP, because neighbors are configured by address and not by name.

**Transit traffic is not affected.** The router forwards it unless a `forward` filter drops it.
Without a `forward` filter that uses `state`, and without a [NAT](nat.md) rule for the traffic, no
connections are tracked. A flood of new connections then cannot exhaust the connection table.

**Traffic between the members of a bridge is not filtered**, see [Bridging](bridges.md#bridging).
Filters only apply to packets that the router routes.

If a WireGuard tunnel has a `routing-instance`, the router tracks its own connections even with
`control-plane disable`, to keep the instances separate.

## Firewall filters

A filter is a list of terms. It is applied to one or more directions:

| Direction | Traffic |
|---|---|
| `input` | Addressed to the router |
| `forward` | Routed through the router |
| `output` | Sent by the router |

Without a filter, a direction accepts all traffic. This example limits management access to an
administrative network, and protects others from a customer: packets with
spoofed source addresses are dropped, and SMTP is rejected:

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
        term smtp {
            from {
                interface eth1;
                protocol tcp;
                destination-port 25;
            }
            then reject;
        }
        term assigned-addresses {
            from {
                interface eth1;
                source-address 203.0.113.0/24;
            }
            then accept;
        }
        term spoofed {
            from interface eth1;
            then {
                log;
                discard;
            }
        }
    }
}
```

* Terms are evaluated in order. The first `accept`, `discard`, or `reject` decides. `smtp` is
  therefore before the term that accepts all traffic of the customer. A term that only contains
  `log`, or `next-term`, does not decide.
* All conditions in `from` must match. Several values of one condition are alternatives.
* **Packets that no term decides are discarded**, unless `default-action accept` is set.
* `limit 100` matches at most 100 packets per second. Accept with a limit, and discard the rest in
  the next term.
* `then maximum-rate 50m` drops packets above 50 Mbit/s, for all packets of the term together, see
  [Policing](qos.md#policing).
* `dscp` matches and sets the DSCP value, see [QoS](qos.md).
* `firewall clamp-mss wg0` adjusts the TCP segment size for a tunnel, see [MTU and TCP
  MSS](tunnels.md#mtu-and-tcp-mss).

**An `input` filter that discards by default must accept the traffic that the router needs:**

| Traffic | Condition |
|---|---|
| Replies to the router | `state [ established related ]` |
| ICMP. IPv6 does not work without it | `protocol [ icmp icmpv6 ]` |
| BGP | TCP port 179 from your neighbors, and the UDP ports of BFD if used |
| Management | The TCP ports of SSH (22), API (8443), and metrics (9100) |
| DHCPv6 client | UDP from port 547 to port 546 |
| Tunnels and services | The ports and protocols of configured tunnels, DNS servers, and DHCP relay |

Use `commit confirmed` for every change of an `input` filter.

## Stateful filter

This filter allows a network to open connections to the outside, and only accepts replies from
there:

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

**Do not use stateful filters on routers with asymmetric paths**, such as an edge router with two
providers. The router only sees one direction of many connections, and drops them.

## Source address validation

Customers should only send packets with their own source addresses. Otherwise, they can attack
others with spoofed addresses (BCP 38, BCP 84). `source-check` compares the source address of
received packets with the routing table, also known as unicast reverse path forwarding (uRPF):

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
            family inet strict;
            family inet6 strict;
        }
        interface eth2 {
            family inet loose;
        }
    }
}
```

| Mode | Accepts a packet if | Use for |
|---|---|---|
| `strict` | The best route to its source uses the same interface | Customers with a single connection |
| `loose` | Any route to its source exists | Customers and peers with several connections |

It is disabled by default, and applies to all packets that arrive on the interface, including
packets to the router. IPv6 link-local addresses, neighbor discovery, and DHCP are exempt.

* **`strict` drops legitimate packets on asymmetric paths**, for example from a customer with a
  second provider. Do not use it toward providers.
* **A default route matches every source.** With a default route, `loose` only drops sources that
  are routed to `discard`. This includes the default route that Docker adds to a container. With a
  full table and no default route, `loose` drops all addresses that nobody announces.
* Both modes drop packets from prefixes that are routed to `discard`, and packets with an address
  of the router as the source.
* If several interfaces share the traffic to a source, `strict` accepts all of them for IPv4, and
  with the axion images also for IPv6. In a container on an older kernel, this may not work for
  IPv6. Use `loose` there.
* Only routes of the same routing instance are considered, and only routes in the kernel. Routes
  that `forwarding-table export` rejects do not count.
* Configure each unit separately, such as `eth2.100`. `eth2` only covers untagged packets. An
  address family that is not configured is not checked.

Use `commit confirmed`, and verify with `show firewall source-check`.

## Verification

| Command | Output |
|---|---|
| `show firewall` | All filters, with packets and bytes of each term |
| `show firewall input`, `forward`, `output` | The filter that is applied in this direction |
| `show firewall filter NAME` | One filter, even if it is not applied |
| `show firewall control-plane` | Packets that the control plane protection dropped |
| `show firewall source-check` | Packets that the source address validation dropped, per interface |
| `show firewall rules` | The nftables rules in the kernel, for super-users |
| `monitor firewall` | Live packet rates. Accepts the same arguments |
| `show log source firewall` | Packets of terms with `log` |

```
admin@edge1> show firewall input
Tracked connections: 812 of 262,144

Filter     Term           Action   Packets     Bytes  Place
TO-ROUTER  management     accept     8,112   1.1 MiB  input
TO-ROUTER  no-management  discard       94   5.4 KiB  input
TO-ROUTER  rest           accept   204,331  61.2 MiB  input
TO-ROUTER  (default)      discard        0       0 B  input
```

`(default)` counts the packets that no term decided. A filter that is applied in two directions
counts both together. A commit that changes the firewall resets all counters except those of ARP.

## Address scans

Public networks are scanned continuously. For each unused address, the router sends ARP or neighbor
discovery requests for three seconds and occupies an entry in the neighbor table. When this table
is full, the resolution of existing hosts is delayed.

The router therefore limits ARP requests for unknown hosts to 100 per second for each network.
Change this with `firewall control-plane arp-query-rate`. Hosts that have sent an ARP message are
known for six hours, up to 16384 hosts, and requests for them are not limited. During a scan, a
host that has been silent for longer may be resolved late. `show firewall` counts the suppressed
requests as `arp-for-unknown-hosts`. IPv6 has no such limit, because its requests are multicasts
that reach few hosts.

The size of the neighbor table depends on the memory, separately for IPv4 and IPv6. A container
uses the table of its host. `show neighbors` lists the entries.

| Memory | Entries |
|---|---|
| Up to 256 MB | 4096 |
| 1 GB | 16384 |
| 4 GB | 65536 |

If you only use a part of a network, configure only this part on the interface, and discard the
rest. Scans of the rest then cause no requests and no entries:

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

The more specific route takes precedence, so hosts in `203.0.113.0/26` remain reachable. This is
most important for IPv6, because a /64 has more addresses than any table. A `forward` filter that
only accepts the addresses in use has the same effect.

## DDoS mitigation

Filters drop packets after they arrive. They cannot help if the connection to the router is
saturated. In this case, ask your provider to drop the traffic:

1. Identify the target with `monitor interfaces` and `monitor traffic eth0`.
2. Announce the target address with the blackhole community of your provider, often `65535:666`
   (`blackhole`). Configure a static route with `discard`, and an export term that adds the
   community.

This configuration announces 203.0.113.66 with the blackhole community. For IPv6, use a `/128`:

```axion
routing-options {
    router-id 192.0.2.2;
    autonomous-system 64496;
    static {
        203.0.113.0/24 {
            discard;
        }
        203.0.113.66/32 {
            discard;
        }
    }
}
policy-options {
    community BLACKHOLE {
        members blackhole;
    }
    policy-statement DEFAULT-ROUTE {
        term default {
            from {
                route-filter 0.0.0.0/0;
            }
            then accept;
        }
    }
    policy-statement TRANSIT-OUT {
        term blackhole {
            from {
                protocol static;
                route-filter 203.0.113.66/32;
            }
            then {
                community {
                    add BLACKHOLE;
                }
                accept;
            }
        }
        term own {
            from {
                protocol static;
                route-filter 203.0.113.0/24;
            }
            then accept;
        }
    }
}
protocols {
    bgp {
        group transit {
            type external;
            import DEFAULT-ROUTE;
            export TRANSIT-OUT;
            family inet {
                prefix-limit 10;
            }
            neighbor 192.0.2.1 {
                peer-as 64500;
            }
        }
    }
}
```

**The address is then unreachable for everyone.** This router discards all traffic to it, and
networks that honor the announcement discard the traffic earlier. The other addresses of the prefix
stay available. Remove the static route when the attack is over.

Only send the announcement to providers that offer this service. Other neighbors usually reject a
`/32`, and if they accept it, they attract the traffic without discarding it. If the router has
several providers, use the term in the export policy of those that support it.

Your customers can send you the same request if your policy allows it, see [Honor blackhole requests
from a neighbor](policy.md#honor-blackhole-requests-from-a-neighbor).
