# Static routes

Static routes for IPv4 and IPv6, backup routes, and gateway checks. All statements are in the
[reference](reference/configuration.md#routing-options).

* [Basic configuration](#basic-configuration): next hops, interfaces, discard routes
* [Backup routes](#backup-routes): use a second gateway if the first one fails
* [Gateway checks](#gateway-checks): detect a failed gateway with pings
* [Verification](#verification): commands and their output

## Basic configuration

IPv4 and IPv6 routes are configured in the same place:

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

The default routes as `set` commands:

```
set routing-options static 0.0.0.0/0 next-hop 192.0.2.1
set routing-options static ::/0 next-hop fe80::1
set routing-options static ::/0 interface eth0
```

| Statement | Meaning |
|---|---|
| `next-hop` | Gateway. With several, traffic is shared between them |
| `interface` | Outgoing interface. Required for link-local gateways (`fe80::/10`). Without a `next-hop`, all packets are sent into the interface, as for a tunnel: `10.99.0.0/16 { interface wg0; }` |
| `discard` | Drop packets silently |
| `reject` | Drop packets, and send an error to the sender |

* A route is active while its interface is up and has a link. If a gateway fails behind a link that
  stays up, for example behind a switch or the bridge of a hypervisor, the route remains active
  unless it has a [gateway check](#gateway-checks).
* Static routes of a VRF are configured under `routing-instances <name> routing-options static`,
  see [Routing instances](vrf.md).
* A default route from DHCP or router advertisements does not need a static route, see [Dynamic
  addresses](addresses.md#dynamic-addresses).
* BGP only advertises static routes that an export policy accepts, for example with
  `from protocol static`, see [Routing policy](policy.md).

## Backup routes

A `backup` becomes active while there is no other route to the prefix. Backups are numbered from 1
to 4, and the lowest number has the highest priority. This default route uses a second gateway, and
rejects packets if neither is available:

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

* A backup accepts the same statements as the route itself.
* "No other route" includes routes from BGP, DHCP, and router advertisements. A prefix with only a
  `backup` is therefore a fallback for a route from BGP:
  `0.0.0.0/0 { backup 1 { next-hop 198.51.100.1; } }`. In [maintenance mode](maintenance-mode.md),
  such a backup becomes active when the sessions are closed, not before.
* For policies, an active backup is a static route: `from protocol static` matches it.
* `show route` lists inactive backups with a low preference and without the mark `*`.

## Gateway checks

In a virtual machine, the link stays up if the cable of the host is disconnected or the gateway
fails. A `check` detects this with pings. In this example, both gateways are checked:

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

| Statement | Default | Meaning |
|---|---|---|
| `interval` | 1 | Seconds between pings |
| `failures` | 3 | Consecutive lost pings until the route is avoided |
| `successes` | 10 | Consecutive replies until the route is used again |
| `address` | the next hop | Host behind the gateway to ping instead |

* An avoided route remains as a last resort behind all others. If no gateway responds, the first
  route is used. A gateway that does not answer pings therefore causes no harm if there is no
  backup.
* If a route has several next hops, only those that respond are used.
* An [input filter](firewall.md) that discards by default must accept `icmp` and `icmpv6`, or
  `state established`. Otherwise, the replies are lost.
* After a restart, gateways are considered reachable until the first pings are lost.

To detect a failure behind the gateway, ping a host on the internet. This host needs its own route
through the same gateway, so that the pings do not follow the backup:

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
        203.0.113.53/32 {
            next-hop 192.0.2.1;
        }
        0.0.0.0/0 {
            next-hop 192.0.2.1;
            check {
                enable;
                address 203.0.113.53;
            }
            backup 1 {
                next-hop 192.0.2.2;
            }
        }
    }
}
```

The router and all hosts behind it then reach 203.0.113.53 only through this gateway.

## Verification

```
show route                      IPv4 routing table
show route inet6                IPv6 routing table
show route 10.20.1.1 detail     route for an address, with all attributes
show route checks               state of the gateway checks
show route instance customers   routing table of an instance
```

The output below is from the example in [Gateway checks](#gateway-checks). The primary gateway is
unreachable, and the backup is active (`*`):

```
admin@edge1> show route checks
Address       Interface  State      For  Last answer  Lost  Sent
192.0.2.1     -          no answer  4s       0.12 ms     7    32
198.51.100.1  -          answers    32s      0.09 ms     0    33
admin@edge1> show route
  Prefix           Protocol  Next hop      Interface  Age  AS path
* 0.0.0.0/0        static    198.51.100.1  eth1       33s  -
  0.0.0.0/0        static    192.0.2.1     eth0       5s   -
* 192.0.2.0/24     device    direct        eth0       33s  -
* 198.51.100.0/24  device    direct        eth1       33s  -
```
