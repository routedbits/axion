# IP addressing

Static and dynamic addresses of the router, and IPv6 router advertisements for hosts. All
statements are in the reference, under [interfaces](reference/configuration.md#interfaces) and
[protocols](reference/configuration.md#protocols). To pass DHCP requests on to a server, see [DHCP
relay](dhcp-relay.md).

## Static addresses

Each address is configured with its prefix length. An interface can have several addresses of each
family:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.10/24;
            address 192.0.2.11/32;
        }
        family inet6 {
            address 2001:db8:1::10/64;
        }
    }
}
```

Static addresses require a [static default route](static.md), or BGP. Verify them with
`show interfaces addresses`:

```
admin@edge1> show interfaces addresses
Interface  Address                       Origin      Description
eth0       192.0.2.10/24                 static      -
eth0       192.0.2.11/32                 static      -
eth0       2001:db8:1::10/64             static      -
eth0       fe80::f488:44ff:fe08:98d4/64  link-local  -
```

## Dynamic addresses

```axion
interfaces {
    eth0 {
        family inet {
            dhcp;
        }
        family inet6 {
            autoconf;
            dhcp;
        }
    }
}
```

| Statement | Provides |
|---|---|
| `family inet dhcp` | IPv4 address, default route, other routes, name servers |
| `family inet6 autoconf` | IPv6 address and default route from router advertisements |
| `family inet6 dhcp` | An additional IPv6 address by DHCPv6. The default route still comes from router advertisements |

* `show dhcp` lists the leases. Static and dynamic addresses can be combined.
* Dynamic addressing works in [routing instances](vrf.md). The routes are added to the instance of
  the interface.
* Learned routes have the lowest preference, including the route to the network of the lease. A
  static or BGP route to the same prefix takes precedence. Learned routes are never advertised to
  BGP neighbors.
* **A DHCP server can send routes to any network, and more specific routes take precedence.** Only
  use `dhcp` on networks that you trust.
* The router uses name servers from DHCP if `system name-server` is not configured.
* The router ignores an MTU from the server. If your provider requires a smaller MTU, such as 1460
  at Google Cloud, configure `mtu`.
* A restart of the management daemon does not affect the address.
* An [input filter](firewall.md) that discards by default must accept ICMPv6, and for DHCPv6, UDP
  from port 547 to port 546.

## Router advertisements

With router advertisements, hosts configure their own IPv6 addresses and learn their default
gateway and name servers:

```axion
interfaces {
    eth1 {
        family inet6 {
            address 2001:db8:1::1/64;
        }
    }
}
protocols {
    router-advertisement {
        interface eth1 {
            name-server 2001:db8:1::53;
            search-domain example.net;
        }
    }
}
```

```
admin@edge1> show interfaces router-advertisement
Interface  Default router for  Last sent  Next in
eth1                      30m     0s ago      15s
```

| Statement | Effect |
|---|---|
| `prefix` | Advertise only these prefixes, with their own lifetimes. By default, all IPv6 prefixes of the interface are advertised |
| `no-autonomous` | Advertise a prefix without letting hosts derive addresses from it. Hosts only derive addresses from a `/64` |
| `default-lifetime 0` | Advertise the prefix, but not this router as a default gateway |
| `preference` | Preference of this router if there are several |
| `nat64-prefix` | Advertise the prefix of a NAT64 router, such as `64:ff9b::/96` (PREF64, RFC 8781). Hosts that support it can use IPv4 addresses without DNS64 |
| `managed`, `other-config` | Refer hosts to a DHCPv6 server. The router is not a DHCPv6 server, but can [relay](dhcp-relay.md) requests to one |

* Supported on `ethN`, `bondN`, `bridgeN`, `l2tpN`, `vxlanN`, and their units. For an interface in
  a [routing instance](vrf.md), the statement is also configured under the global `protocols`.
* When the configuration is removed, the router tells hosts that it is no longer a default gateway.
  Hosts keep their addresses and name servers until the lifetimes expire.
* A message holds 896 bytes of options. A prefix uses 32 bytes, a name server or the
  `nat64-prefix` 16, and a search domain its length plus 2.
* With [VRRP](vrrp.md), router advertisements contain the address of each router and not the
  virtual address.

The router does not assign IPv4 addresses to hosts. Use a DHCP server on the network, or [DHCP
relay](dhcp-relay.md).
