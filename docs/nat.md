# NAT

Source NAT translates the source address of outgoing connections. Destination NAT translates the
destination address of incoming connections (port forwarding). The router only translates traffic
that matches a rule. All statements are in the [reference](reference/configuration.md#nat).

* [Source NAT and port forwarding](#source-nat-and-port-forwarding): a private network behind one public address
* [Rules and actions](#rules-and-actions): conditions, order, restrictions
* [One-to-one NAT](#one-to-one-nat): a public address for a host
* [IPv6 prefix translation](#ipv6-prefix-translation): replace one prefix by another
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

## NAT and firewall filters

[Filters](firewall.md) see the internal addresses. A `forward` filter sees `10.0.0.80` as the
destination of a forwarded port, and `10.0.0.x` as the source of outgoing packets. A `forward`
filter that discards by default must accept the internal target of each destination rule.

## Routing instances

Rules match interfaces in any [routing instance](vrf.md). Packets remain in their instance: NAT
does not connect one instance to another.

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
