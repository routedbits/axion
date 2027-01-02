# NAT

Nothing is translated unless a rule says so. `source` rules change where packets
seem to come from, on their way out. `destination` rules change where they go to,
on their way in.
All statements are in the [reference](reference/configuration.md#nat).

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

Rules are tried in order, and the first that matches decides about a connection.

* [A public address for a host](#a-public-address-for-a-host): both directions
* [IPv6](#ipv6): translation of prefixes
* [Together with the firewall](#together-with-the-firewall): which address filters see
* [Routing instances](#routing-instances): where rules apply
* [Memory and asymmetric paths](#memory-and-asymmetric-paths): what NAT costs, and why both directions must pass this router
* [State](#state): counters, and what was dropped

| `then` | Source rules | Destination rules |
|---|---|---|
| `masquerade` | The address of the outgoing interface, also one from DHCP | |
| `address` | This address | This address |
| `port` | | Together with `address`: this port |
| `prefix` | The same host in this prefix | The same host in this prefix |
| `off` | Leave it alone, such as for a tunnel | Leave it alone |

* A source rule needs `out-interface` and `source-address`, so that a router with
  BGP does not translate what it carries for others.
* A destination rule without `destination-address` is about the addresses of the
  interface that packets arrive on. It cannot take the ports of SSH, the API, BGP
  and others that the router uses there. With `destination-address` you
  can translate any port, or all of them.
* **The router's own connections are not translated**, neither is BGP.
* An address that is not one of an interface must be routed to the router. If it
  is in the network of the provider, add it to the interface as `/32`.
* A change of rules is for new connections. Those that exist go on as before.

## A public address for a host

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
```

## IPv6

All of it works with IPv6, although you rarely need it: route a prefix to your
hosts instead. What makes sense is to translate one prefix to another, if
yours changes with the provider:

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

## Together with the firewall

[Filters](firewall.md) see the addresses inside of the network: a `forward` filter
sees `10.0.0.80` as the destination of a forwarded port, and `10.0.0.x` as the source
of what goes out. A `forward` filter that discards by default must accept the target of
a destination rule.

NAT is not a firewall. If hosts on the network of the provider must not be able to send packets to
`10.0.0.0/24`, write a stateful filter as shown there.

## Routing instances

Rules work on interfaces in [routing instances](vrf.md). Packets stay in
their instance: NAT does not connect one to another.

## Memory and asymmetric paths

The kernel has to remember each translated connection. The router tracks only
packets that rules are about: other traffic stays out of the table, so that a full internet table and a small private network fit
on one router. That does not hold if a `forward` filter uses `state`, or with
`control-plane disable`. Then everything is tracked.

Both directions of a translated connection must pass this router.

## State

```
show nat                   connections per rule since the last change, and the size of the table
show nat translations      connections that are translated now: state, addresses before and after
show nat translations 10.0.0.5        only those with this address, before or after; a prefix works too
show log source kernel     "table full" if there are more than it can take
monitor traffic eth0       packets as they are on the wire, after translation
```

`show nat translations` lists connections of all routing instances. It stops after
1000; the [API](api.md) returns more with `limit`. `Expires in` is when the router
forgets a connection if no more packets come. For TCP, `State` is that of the
connection; for others it says whether there was an answer.
