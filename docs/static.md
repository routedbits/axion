# Static routes

IPv4 and IPv6 routes are in the same place; the prefix tells which one it is.
All statements are in the [reference](reference/configuration.md#routing-options).

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.10/24;
        }
        family inet6 {
            address 2001:db8:1::10/64;
        }
    }
    eth1 {
        family inet {
            address 10.0.0.1/24;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 192.0.2.1;
        }
        ::/0 {
            next-hop fe80::1;
            interface eth0;
        }
        10.20.0.0/16 {
            next-hop [ 10.0.0.2 10.0.0.3 ];
        }
        203.0.113.0/24 {
            discard;
        }
    }
}
```

The same as commands:

```
set routing-options static 0.0.0.0/0 next-hop 192.0.2.1
set routing-options static ::/0 next-hop fe80::1
set routing-options static ::/0 interface eth0
```

| Statement | |
|---|---|
| `next-hop` | The gateway. Several share the traffic |
| `interface` | Needed for gateways that start with `fe80:`. Without a `next-hop`, everything goes into the interface, as for a tunnel: `10.99.0.0/16 { interface wg0; }` |
| `discard` | Drop the packets silently |
| `reject` | Drop them and tell the sender |

* A route is only used while its interface is up and has a link. The router does not notice
  a gateway that stops answering behind a link that stays up, for example behind a switch
  or the bridge of a hypervisor, unless there is a [check](#check-the-gateway).
* Routes of a VRF are below `routing-instances <name> routing-options static`, see
  [Routing instances](vrf.md).
* A default route from DHCP or router advertisements needs no static one, see
  [Addresses](addresses.md#addresses-from-the-provider).
* BGP announces static routes only if an export policy accepts them:
  `from protocol static`, see [Policy](policy.md).

## Backup routes

A `backup` takes over while there is no other route to the prefix, and steps back when there
is one again. The lowest number comes first, from 1 to 4:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.10/24;
        }
    }
    eth1 {
        family inet {
            address 198.51.100.10/24;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 192.0.2.1;
            backup 1 {
                next-hop 198.51.100.1;
            }
            backup 2 {
                reject;
            }
        }
    }
}
```

* A backup has the same statements as the route itself.
* "No other route" includes those from BGP, DHCP and router advertisements. So a prefix with
  only a `backup` is a static route for the time when BGP does not deliver one:
  `0.0.0.0/0 { backup 1 { next-hop 198.51.100.1; } }`. During
  [maintenance](operations.md#take-a-router-out-of-service), it takes over once the sessions are
  closed, and not before.
* For a policy, a backup in use is a static route too: `from protocol static` accepts it.
* `show route` lists backups that wait, with a low preference and without the mark of a route
  in use.

## Check the gateway

In a virtual machine, the link stays up when the cable of the host is unplugged or the gateway
fails. A `check` notices that with pings. Here, both ways to the internet have one:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.10/24;
        }
    }
    eth1 {
        family inet {
            address 198.51.100.10/24;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 192.0.2.1;
            check {
                enable;
            }
            backup 1 {
                next-hop 198.51.100.1;
                check {
                    enable;
                }
            }
        }
    }
}
```

* One ping per second. After 3 without an answer, the route is avoided; after 10 answers in a
  row, it is used again. `interval`, `failures` and `successes` change that.
* A route that is avoided stays as a last resort behind all others. If nobody answers, the
  first one is used. So a gateway that ignores pings does no harm as long as it has no backup.
* Of several `next-hop`, only those that answer are used.
* If your `input` filter discards by default, it must accept `icmp` and `icmpv6`, or
  `state established`. Otherwise the answers do not arrive.
* After a restart, gateways count as reachable until the first pings are lost.

If the gateway answers but the internet behind it is gone, ping a host there instead. It needs a
route of its own through the same gateway, so that the pings do not take the backup:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.10/24;
        }
    }
}
routing-options {
    static {
        1.1.1.1/32 {
            next-hop 192.0.2.1;
        }
        0.0.0.0/0 {
            next-hop 192.0.2.1;
            check {
                enable;
                address 1.1.1.1;
            }
            backup 1 {
                next-hop 192.0.2.2;
            }
        }
    }
}
```

The router itself and everybody behind it then reach 1.1.1.1 only through this gateway.

## Displays

```
show route                      IPv4
show route inet6                IPv6
show route checks               whether the gateways answer
show route instance customers   a routing instance
show route 10.20.1.1 detail     which route is used for an address
```
