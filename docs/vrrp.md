# VRRP

Hosts know one gateway. If it fails, they are cut off, although another router is next to
it. With VRRP, routers share the address of the gateway: one of them has it, and another
one takes over if that fails. Hosts need no change.
All statements are in the [reference](reference/configuration.md#protocols).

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

The other router has an address of its own, such as 192.0.2.3, the same `virtual-address`,
and no `priority`, which means 100. Hosts use 192.0.2.1 or fe80::1 as their gateway.

| | |
|---|---|
| `group` | Number that all routers with the same address use, 1 to 255 |
| `virtual-address` | The shared addresses. IPv6 needs a link-local one with them |
| `priority` | The router with the highest one has the addresses. 100 if it is missing |
| `advertise-interval` | Milliseconds between two messages, 1000 if it is missing. Others take over after about three of them without an answer. Use the same everywhere |
| `no-preempt` | Do not take the addresses back from a router that works |
| `preempt-delay` | Seconds to wait before taking them back |
| `track` | Lower the priority while an interface has no link, or a route is missing |

* **Each router needs an address of its own** in the same network, besides the shared one.
* After a start, a router has no routes yet. `preempt-delay` gives it time to learn them
  before it takes over from one that works.
* Without `track`, traffic goes to a router whose uplink is gone. `priority-cost` says how
  much the priority loses. Without it, 1 is left, so any other router is better.
* A route is tracked by its exact prefix, in the routing instance of the interface.
* A router with `no-preempt` does not take over from one that works, even if that has lost
  its uplink. The exception is [maintenance](#maintenance).
* `virtual-address` may be for IPv4, IPv6 or both. They are decided apart.
* Bundles, bridges, L2TP sessions, VXLAN and units work like cards: `interface bond0.100`. In a
  [routing instance](vrf.md), the interface decides.

Two routers can share the work: with two groups, each has the higher priority in one of
them, and half of the hosts use the address of the other group.

## State

```
axion> show vrrp
Interface  Group  State    For   Priority  Active router            Addresses
eth1          10  active   3d4h       200  192.0.2.2                192.0.2.1, 192.0.2.5
eth1          10  standby  5m          50  fe80::5054:ff:fe12:3456  2001:db8:10::1
```

`show vrrp detail` also tells why the state has changed, and what is missing. Each change
is in the log, but not more than 10 a minute. The metrics are `axion_vrrp_state`, `axion_vrrp_priority` and
`axion_vrrp_changes_total`.

## Maintenance

While the whole router is [in maintenance](operations.md#take-a-router-out-of-service), it
leaves the addresses to any other router that is ready. The same for the addresses on a single
[interface](operations.md#an-interface) in maintenance. Its priority is 2, and it works until
another one takes over. That takes three to four intervals.

* A router with `no-preempt` takes over as well: 2 means maintenance.
* One that has lost what it tracks has the priority 1 and does not. With a `priority-cost`, it
  is worse but usable, so it takes over if more than 2 is left.
* One that still waits for its `preempt-delay` takes over after that.
* A router that tracks nothing takes over even if its uplink is gone.
* As long as there is no better router, this one keeps the addresses.

Routers of others that do not preempt, and Axion before this version, do not know what 2
means. They take over when this router restarts or turns off, as it then gives up the
addresses.

Once the router is back in service, its own priority counts again, also `preempt-delay` and
`no-preempt`. Maintenance of a single neighbor changes nothing here.

`show vrrp` and `show maintenance` show it:

```
axion> show vrrp
Interface  Group  State              For  Priority  Active router  Addresses
eth1          10  standby, draining  2m          2  192.0.2.3      192.0.2.1
```

Do not configure the priorities 1 and 2. A router with one of them does not take over from one
in maintenance, and 2 gives the addresses to routers with `no-preempt` at any time.

## What to know

* **VRRP has no protection.** Whoever is in the network can take the address, as they can
  with ARP. Messages from other networks are ignored.
* The firewall does not have to accept VRRP: it is handled below it, and only on interfaces
  that have it configured.
* It is version 3 (RFC 9568). Routers that only speak version 2 do not work with it.
* The shared address moves without a MAC address of its own. The router that takes over
  tells all hosts its MAC address, which they have to accept. Nearly all do. In return, it works
  on virtual machines without changes to the hypervisor.
* A commit that changes something else does not move the address, nor does a restart of the
  management daemon, which takes some seconds: with an `advertise-interval` below 1000,
  another router takes over meanwhile. Before a reboot, the router passes it on.
* Services of the router, such as SSH, can be reached through the shared address. That is
  a different router from time to time, so manage routers by their own addresses.
* [Router advertisements](addresses.md#addresses-for-hosts) announce each router by its own address, and do not
  use the shared one. Set fe80::1 as the gateway of hosts, or leave out VRRP for IPv6.
* `protocol direct` in a [policy](policy.md) includes the shared address, as 192.0.2.1/32.
