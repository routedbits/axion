# Static routes

IPv4 and IPv6 routes are in the same place; the prefix tells which one it is.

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

* A route is only used while its gateway can be reached through an interface that is up.
  The router does not notice a gateway that stops answering.
* Routes of a VRF are below `routing-instances <name> routing-options static`, see
  [Routing instances](vrf.md).
* A default route from DHCP or router advertisements needs no static one, see
  [Interfaces](interfaces.md#addresses-from-the-provider).
* BGP announces static routes only if an export policy accepts them:
  `from protocol static`, see [Policy](policy.md).

To see them:

```
show route                      IPv4
show route inet6                IPv6
show route vrf customers        a routing instance
show route 10.20.1.1 detail     which route is used for an address
```
