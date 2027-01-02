# VRRP

VRRP provides a redundant default gateway. Several routers share a virtual address, which one of
them (the active router) uses. If it fails, a standby router takes over, without any change on the
hosts. All statements are in the [reference](reference/configuration.md#protocols).

* [Configuration](#configuration): two routers with tracking
* [Options](#options): priority, timers, preemption
* [Load sharing](#load-sharing): two groups
* [Verification](#verification): state and priority
* [Maintenance mode](#maintenance-mode): hand over the address
* [Limitations and notes](#limitations-and-notes): security, MAC address, versions

## Configuration

The first router is preferred, because it has the higher priority. It gives up the address if its
uplink `eth0` fails or its default route is missing:

```axion
interfaces {
    eth0 {
        family inet {
            address 198.51.100.2/30;
        }
    }
    eth1 {
        family inet {
            address 192.0.2.2/24;
        }
        family inet6 {
            address 2001:db8:10::2/64;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 198.51.100.1;
        }
    }
}
protocols {
    vrrp {
        interface eth1 {
            group 10 {
                virtual-address [ 192.0.2.1 fe80::1 2001:db8:10::1 ];
                priority 200;
                preempt-delay 60;
                track {
                    interface eth0;
                    route 0.0.0.0/0;
                }
            }
        }
    }
}
```

The second router uses the default priority of 100:

```axion
interfaces {
    eth0 {
        family inet {
            address 198.51.100.6/30;
        }
    }
    eth1 {
        family inet {
            address 192.0.2.3/24;
        }
        family inet6 {
            address 2001:db8:10::3/64;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 198.51.100.5;
        }
    }
}
protocols {
    vrrp {
        interface eth1 {
            group 10 {
                virtual-address [ 192.0.2.1 fe80::1 2001:db8:10::1 ];
                track {
                    interface eth0;
                    route 0.0.0.0/0;
                }
            }
        }
    }
}
```

A static route is missing when its interface has no link. With BGP, the tracked route also
disappears when the provider withdraws it.

Hosts use 192.0.2.1 or fe80::1 as their default gateway. **Each router needs its own address** in
the same network, in addition to the virtual address.

## Options

| Statement | Default | Meaning |
|---|---|---|
| `group` | | Group number from 1 to 255, the same on all routers that share the address |
| `virtual-address` | | Virtual addresses for IPv4, IPv6, or both. IPv6 requires a link-local address. The active router is elected separately for each family |
| `priority` | 100 | The router with the highest priority is active |
| `advertise-interval` | 1000 | Milliseconds between advertisements, the same on all routers. A standby router takes over after about three missed ones |
| `no-preempt` | off | Do not take over from a working router with a lower priority |
| `preempt-delay` | | Seconds to wait before taking over from a working router. After a restart, this gives BGP time to learn routes |
| `track` | | Lower the priority while an interface has no link, or a route is missing |
| `priority-cost` | | Amount by which a failed `track` lowers the priority. Without it, the priority drops to 1, so any other router is preferred |

* Without `track`, traffic is still sent to a router whose uplink has failed.
* A tracked route must match the exact prefix, in the routing instance of the interface.
* With `no-preempt`, a router does not take over from a working router even if that router has lost
  its uplink. The exception is [maintenance mode](#maintenance-mode).
* VRRP runs on Ethernet ports, aggregated interfaces, bridges, L2TPv3, VXLAN, and their units, such
  as `interface bond0.100`. For an interface in a [routing instance](vrf.md), the statement is also
  configured under the global `protocols`.

## Load sharing

To use both routers, configure two groups with different virtual addresses. Each router has the
higher priority in one of them. Assign one virtual address as the gateway to half of the hosts, and
the other address to the rest.

## Verification

```
admin@edge1> show vrrp
Interface  Group  State   For    Priority  Active router              Addresses
eth1          10  active  1m11s       200  192.0.2.2                  192.0.2.1
eth1          10  active  1m11s       200  fe80::7cea:d9ff:fe1f:ac01  2001:db8:10::1
```

`show vrrp detail` shows the reason for the last change, and failed tracking. Here, `eth0` has no
link, so the other router has taken over:

```
admin@edge1> show vrrp detail
eth1 group 10, IPv4
  State:          standby for 2s
  Reason:         192.0.2.3 has a higher priority
  Changes:        5
  Instance:       default
  Addresses:      192.0.2.1
  Active router:  192.0.2.3
  Priority:       1 instead of 200
  Missing:        interface eth0, route 0.0.0.0/0
```

The log contains each change, up to 10 per minute. The metrics are `axion_vrrp_state`,
`axion_vrrp_priority`, and `axion_vrrp_changes_total`.

## Maintenance mode

If the whole router or the [interface](maintenance-mode.md#drain-an-interface) is in maintenance
mode, the router lowers its priority to 2 and remains active until another router takes over, which
takes three to four intervals:

```
admin@edge1> show vrrp
Interface  Group  State              For  Priority  Active router            Addresses
eth1          10  standby, draining  1s          2  192.0.2.3                192.0.2.1
eth1          10  standby, draining  1s          2  fe80::4804:ff:fe97:1023  2001:db8:10::1
```

| Other router | Behavior |
|---|---|
| With `no-preempt` | Takes over, because priority 2 indicates maintenance |
| With a failed `track` | Priority 1: does not take over. With `priority-cost`, it takes over if its remaining priority is above 2 |
| Waiting for its `preempt-delay` | Takes over after the delay |
| Without `track` | Takes over even if its uplink has failed |
| None available | This router remains active |
| Routers of other vendors that do not preempt, and older axion versions | Do not recognize priority 2. They take over when this router restarts or shuts down, because it then releases the address |

After maintenance, the configured priority, `preempt-delay`, and `no-preempt` apply again.
Maintenance of a single neighbor does not affect VRRP.

**Do not configure the priorities 1 and 2.** A router with one of them does not take over from a
router in maintenance, and with priority 2, routers with `no-preempt` take over at any time.

## Limitations and notes

* **VRRP is not authenticated.** Any host in the network can claim the address, as with ARP.
  Messages from other networks are ignored.
* The firewall does not need to accept VRRP. The router processes it before the filters, and only
  on configured interfaces.
* Only VRRP version 3 (RFC 9568) is supported. Routers that only support version 2 are not
  compatible.
* The virtual address uses the MAC address of the active router, and not a virtual MAC address.
  After a change, the new active router announces its MAC address to all hosts. Nearly all hosts
  accept this. In return, VRRP works in virtual machines without changes to the hypervisor.
* A commit that changes other settings does not move the address. A restart of the management
  daemon takes a few seconds: with an `advertise-interval` below 1000, another router takes over
  temporarily. Before a reboot, the router hands over the address.
* SSH and other services of the router are reachable through the virtual address. For management,
  use the address that belongs to one router, because the virtual address can move.
* [Router advertisements](addresses.md#router-advertisements) contain the link-local address of each
  router and not the virtual one. Configure fe80::1 as the gateway of the hosts, or do not use VRRP for IPv6.
* In a [policy](policy.md), `protocol direct` includes the virtual address, such as 192.0.2.1/32.
