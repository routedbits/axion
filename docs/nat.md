# NAT

Source NAT translates the source address of outgoing connections. Destination NAT translates the
destination address of incoming connections (port forwarding). The router only translates traffic
that matches a rule. All statements are in the [reference](reference/configuration.md#nat).

* [Source NAT and port forwarding](#source-nat-and-port-forwarding): a private network behind one public address
* [Rules and actions](#rules-and-actions): conditions, order, restrictions
* [One-to-one NAT](#one-to-one-nat): a public address for a host
* [IPv6 prefix translation](#ipv6-prefix-translation): replace one prefix by another
* [NAT64](#nat64): IPv4 for IPv6-only hosts
* [NAT and firewall filters](#nat-and-firewall-filters): which addresses a filter sees
* [Routing instances](#routing-instances): where rules apply
* [Connection tracking](#connection-tracking): memory, asymmetric paths
* [Verification](#verification): rules and active translations

## Source NAT and port forwarding

Hosts in 10.0.0.0/24 share the address of `eth0`. Ports 80 and 443 are forwarded to one server, and
port 2222 to port 22 of another:

```axion
interfaces {
    eth0 {
        description "Provider";
        family inet {
            address 192.0.2.10/24;
        }
    }
    eth1 {
        description "Private network";
        family inet {
            address 10.0.0.1/24;
        }
    }
}
nat {
    source {
        rule LAN {
            from {
                out-interface eth0;
                source-address 10.0.0.0/24;
            }
            then masquerade;
        }
    }
    destination {
        rule WEB {
            from {
                interface eth0;
                protocol tcp;
                destination-port [ 80 443 ];
            }
            then address 10.0.0.80;
        }
        rule GIT {
            from {
                interface eth0;
                protocol tcp;
                destination-port 2222;
            }
            then {
                address 10.0.0.9;
                port 22;
            }
        }
    }
}
```

This does not protect the private network. Add a [stateful filter](firewall.md#stateful-filter) if
hosts in the network of the provider must not reach `10.0.0.0/24`. A complete example with a filter
is in [Office router with two providers](examples.md#office-router-with-two-providers).

## Rules and actions

Rules are evaluated in order. The first matching rule decides for the connection.

| `then` | Source rule | Destination rule |
|---|---|---|
| `masquerade` | Address of the outgoing interface, including addresses from DHCP | |
| `address` | This address | This address |
| `port` | | This port, together with `address` |
| `prefix` | The same host in this prefix | The same host in this prefix |
| `no-translation` | No translation, for example for a tunnel | No translation |

* A source rule requires `out-interface` and `source-address`, so that a BGP router does not
  translate transit traffic.
* A destination rule without `destination-address` applies to the addresses of the interface where
  packets arrive. It cannot use the ports of SSH, the API, BGP, and other services that the router
  uses there. With `destination-address`, you can translate any port, or all ports.
* **Connections of the router itself, including BGP, are not translated.**
* An address that is not configured on an interface must be routed to the router. If it belongs to
  the network of the provider, add it to the interface as a `/32`.
* Changed rules apply to new connections. Existing connections are not affected.

## One-to-one NAT

A mail server at 10.0.0.25 uses 192.0.2.11 in both directions. The translation alone would expose
all ports of the server, so a `forward` filter only allows mail from outside:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.10/24;
            address 192.0.2.11/32;
        }
    }
    eth1 {
        family inet {
            address 10.0.0.1/24;
        }
    }
}
nat {
    source {
        rule MAIL {
            from {
                out-interface eth0;
                source-address 10.0.0.25/32;
            }
            then address 192.0.2.11;
        }
    }
    destination {
        rule MAIL {
            from destination-address 192.0.2.11/32;
            then address 10.0.0.25;
        }
    }
}
firewall {
    forward SERVERS;
    filter SERVERS {
        term established {
            from state [ established related ];
            then accept;
        }
        term outbound {
            from interface eth1;
            then accept;
        }
        term mail {
            from {
                destination-address 10.0.0.25/32;
                protocol tcp;
                destination-port [ 25 465 587 993 ];
            }
            then accept;
        }
        term rest {
            then discard;
        }
    }
}
```

## IPv6 prefix translation

IPv6 normally requires no NAT: route a prefix to your hosts instead. Translating one prefix to
another is useful if your prefix changes with the provider:

```axion
interfaces {
    eth0 {
        family inet6 {
            autoconf;
        }
    }
}
nat {
    source {
        rule OUT {
            from {
                out-interface eth0;
                source-address fd00:1::/48;
            }
            then prefix 2001:db8:1::/48;
        }
    }
    destination {
        rule IN {
            from destination-address 2001:db8:1::/48;
            then prefix fd00:1::/48;
        }
    }
}
```

All other rules also work with IPv6.

## NAT64

With NAT64, IPv6-only hosts reach IPv4-only hosts. An IPv6 prefix of 96 bits
stands for all IPv4 addresses: packets to `64:ff9b::198.51.100.7` go to `198.51.100.7`, and leave
with an IPv4 address that the clients share.

In this example, the clients are in `2001:db8:10::/64` and share the addresses `192.0.2.64` to
`192.0.2.67`:

```axion
interfaces {
    eth0 {
        description "IPv4 and IPv6 upstream";
        family inet {
            address 198.51.100.2/30;
        }
        family inet6 {
            address 2001:db8::2/64;
        }
    }
    eth1 {
        description "IPv6-only hosts";
        family inet6 {
            address 2001:db8:10::1/64;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 198.51.100.1;
        }
        ::/0 {
            next-hop 2001:db8::1;
        }
        192.0.2.64/30 {
            discard;
        }
    }
}
nat {
    nat64 {
        from {
            source-address 2001:db8:10::/64;
            interface eth1;
        }
        then address 192.0.2.64/30;
    }
}
```

The upstream must route the addresses to this router. With the static route, [BGP](bgp.md) can
announce them. Packets to these addresses that belong to no session are dropped, with or without the
route. With a single IPv4 address, such as that of a small virtual machine, use `then masquerade`
instead.

| Statement | Meaning |
|---|---|
| `prefix` | The IPv6 prefix. The default is the well-known prefix `64:ff9b::/96` |
| `from source-address` | IPv6 prefixes of the clients. Required, so that nobody else can use the translation |
| `from interface` | Only packets that arrive on these interfaces. Recommended, see [below](#access-control) |
| `then address`, `then masquerade` | The IPv4 address, a prefix of them, or the address of the outgoing interface. Each client keeps the same address |
| `then port` | Range of TCP and UDP ports. The default, 1024-32767, is below the ports that the router uses itself |
| `allow-private-destinations` | Also translate to private addresses such as `10.0.0.0/8`, but never to link-local addresses (`169.254.0.0/16`). This needs a `prefix` of your own, which has to be routed to this router |
| `maximum-clients` | How many IPv6 addresses may use it at the same time. The default is 4,096 |
| `maximum-clients-per-network` | How many of them may be in the same /64. The default is a quarter of `maximum-clients`, or all of them if `source-address` is only one /64 |
| `maximum-sessions` | How many connections each of them may have. The default is 1,000 |
| `mtu` | The smallest MTU in the network of the clients. The default is 1500 |
| `routing-instance`, `outside-routing-instance` | The [routing instances](vrf.md) of the IPv6 and the IPv4 side |

### DNS64

Hosts learn the translated addresses from DNS. A resolver with DNS64 answers with
`64:ff9b::198.51.100.7` if a name only has the IPv4 address `198.51.100.7`. The router has no
resolver. Run one in your network that supports DNS64, such as BIND or Unbound, set it to the same
prefix, and announce its address to the hosts. Many providers also offer public resolvers with DNS64
for the well-known prefix.

To test without DNS64, append the IPv4 address to the prefix on a client:
`ping 64:ff9b::198.51.100.7`.

### Access control

Source addresses are easy to spoof:

* Without `from interface`, a packet from the internet with the source address of a client is
  translated as well, and counts toward the sessions of this client. Set `from interface` to the
  interfaces of the clients.
* A client can use addresses of other networks in `source-address`. Enable
  [source address validation](firewall.md#source-address-validation) in `strict` mode for IPv6 on
  the interfaces of the clients, unless their paths are asymmetric.

The router drops packets whose source address is inside of the NAT64 prefix, and IPv4 packets from
outside with an address in `240.0.0.0/5`, which it uses itself.

### Limits

Each client has 31,744 ports for TCP, and as many for UDP, if it is alone on an IPv4 address. All
clients of an address share them. Connections to different servers can use the same port, so the
practical limit is higher.

A connection takes about 250 bytes of memory, and a client about 200. Connections are in the same
table as those of other NAT rules. Its size depends on the memory of the machine: 2,048 connections
with 256 MB, 4,096 with 512 MB and 8,192 with 1 GB. `show nat` has the number. Lower
`maximum-sessions` on a small machine, so that a few clients cannot fill the table. The router
writes a warning to the log when three quarters of this table, of `maximum-clients` or of
`maximum-clients-per-network` are in use.

If the `forward` filter uses `state`, each session takes two entries in the table: one for its IPv6
side and one for its IPv4 side. Half as many sessions fit then.

Hosts often use several IPv6 addresses, and each of them counts as a client. A host can also invent
addresses. `maximum-clients-per-network` prevents the hosts of one /64 from using up the clients of
other networks. This protection has limits:

* With the default of a quarter, four networks can fill the table. A customer with a /56 has 256
  networks of this size. Limit `source-address` to the prefixes that are in use, and set a smaller
  `maximum-clients-per-network` if customers have several.
* It is not effective if hosts can spoof addresses of other networks, see [Access
  control](#access-control).
* Hosts within a /64 cannot be distinguished. Raise the limit if a single network has more hosts:

```axion
nat {
    nat64 {
        from source-address [ 2001:db8:10::/64 2001:db8:20::/64 ];
        then masquerade;
        maximum-clients 8192;
        maximum-clients-per-network 6000;
    }
}
```

A client is forgotten after 2 hours and 4 minutes without a packet. While three quarters of
`maximum-clients` are in use, 10 minutes are enough, and the same is true for the clients of a /64
that has three quarters of its limit. Connections of a client that is forgotten end.

A change of `prefix`, `maximum-clients` or `maximum-clients-per-network` ends the connections that
exist.

### Restrictions

* Only TCP, UDP, ping and the ICMP errors that belong to them are translated.
* The router drops fragmented pings, IPv4 packets with options, IPv6 packets with extension headers
  other than the fragment header, and UDP fragments without a checksum.
* IPv4 hosts cannot open connections to IPv6 hosts, and clients cannot reach each other through
  their IPv4 addresses. The port of a client depends on the server that it talks to (*address and
  port-dependent mapping*), so peer-to-peer applications may need a relay. RFC 6146 describes
  mappings that do not depend on the server.
* IPv4 packets that may be fragmented are fragmented to fit `mtu`. RFC 7915 recommends 1280 bytes.
  If a link in the network of the clients has a smaller MTU than `mtu`, such packets may be lost there.
* ICMP errors about fragments are dropped.
* RFC 6146 keeps a TCP connection for at least 2 hours and 4 minutes without a packet. The router
  does not while there are [almost too many clients](#limits).
* Protocols that carry IPv4 addresses in their messages, such as active FTP, do not work.

### NAT64 and firewall filters

The `forward` [filter](firewall.md) sees each packet twice:

1. As IPv6, from the client to the prefix. Filter clients and destinations here.
2. As IPv4, from an address in `240.0.0.0/5` to the server. The router uses these reserved addresses
   between the two translations. `show nat64 clients` lists them.

Answers pass in the opposite order. A filter that discards by default has to accept both. This one
accepts everything from the clients, and the answers:

```axion
firewall {
    forward FORWARD;
    filter FORWARD {
        term answers {
            from state [ established related ];
            then accept;
        }
        term clients {
            from source-address [ 2001:db8:10::/64 240.0.0.0/5 ];
            then accept;
        }
    }
}
```

The addresses of the router itself cannot be reached through the translation.

### NAT64 in containers

A container requires an additional capability: `--cap-add BPF`. The host requires Linux 5.12 or later
and the modules `veth`, `sch_ingress`, `cls_bpf` and `nft_connlimit`. The router is tested with Linux
6.1 and later.

`BPF` lets root in the container load programs into the kernel of the host. The kernel checks them
first: they cannot read memory of the kernel, which would take the capability `PERFMON`, and
together with `NET_ADMIN` they only see packets in the network of the container. But an error in this
check would affect the whole host. Do not add `BPF` to containers that run code you do not trust.

## NAT and firewall filters

[Filters](firewall.md) see the internal addresses. A `forward` filter sees `10.0.0.80` as the
destination of a forwarded port, and `10.0.0.x` as the source of outgoing packets. A `forward`
filter that discards by default must accept the internal target of each destination rule.

## Routing instances

Rules match interfaces in any [routing instance](vrf.md). Packets remain in their instance: NAT
does not connect one instance to another. Only [NAT64](#nat64) can have its two sides in different
instances.

## Connection tracking

The kernel stores every translated connection. Only packets that match the scope of a rule are
tracked, so a full routing table and a small private network can share one router. This does not
apply if a `forward` filter uses `state`, or with `control-plane disable`: the router then tracks
all connections.

Both directions of a translated connection must pass through this router.

## Verification

| Command | Output |
|---|---|
| `show nat` | Connections per rule since the last change, and the size of the connection table |
| `show nat translations` | Active translations |
| `show nat translations 10.0.0.5` | Only translations of this address or prefix, before or after translation |
| `show nat64` | Clients of NAT64, and packets that were dropped |
| `show nat64 clients` | IPv6 addresses of the clients, and the addresses that IPv4 filters see |
| `show log source kernel` | Contains "table full" if the connection table is exhausted |
| `monitor traffic eth0` | Packets on the wire, after translation |

```
admin@office> show nat
Tracked connections: 3 of 262,144

Direction    Rule     Connections
destination  WEB                1
source       PRIMARY            2
source       BACKUP             0
admin@office> show nat translations
Protocol  Source     Destination   State     New source  Expires in
icmp      10.0.0.80  203.0.113.80  answered  192.0.2.2          29s
icmp      10.0.0.80  203.0.113.80  answered  192.0.2.2          29s
```

`show nat translations` includes all routing instances and stops after 1000 entries. The
[API](api.md) returns more with `limit`. `Expires in` is the time until the router removes a
connection without further packets. `State` is the TCP state, and for other protocols whether there
was a reply.
