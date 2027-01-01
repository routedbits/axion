# Addresses

How interfaces get addresses from a provider, and how hosts get theirs from this router.
All statements are in the reference, under [interfaces](reference/configuration.md#interfaces)
and [protocols](reference/configuration.md#protocols).

## Addresses from the provider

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

| Statement | Gets |
|---|---|
| `family inet dhcp` | Address, default route, other routes, name servers |
| `family inet6 autoconf` | Address and default route from router advertisements |
| `family inet6 dhcp` | An additional address by DHCPv6; the default route still comes from router advertisements |

* `show dhcp` lists the leases. Static addresses may be used as well.
* The network of a lease has the same low preference as its other routes. But a server
  may send routes to any network, and more specific ones win: use `dhcp` only where you
  trust the segment.
* Name servers from DHCP are used if `system name-server` is not set.
* Learned routes have the lowest preference: static and BGP routes for the same
  prefix win. They are never advertised to BGP neighbors.
* An MTU sent by the server is not used. Set `mtu` if your provider needs a
  smaller one, such as 1460 at Google Cloud.
* Restarting the management daemon does not lose the address.
* If you write an [input filter](firewall.md) that discards by default, accept
  ICMPv6, and UDP from port 547 to 546 for DHCPv6.

It works in [routing instances](vrf.md) too.

## Addresses for hosts

With router advertisements, hosts on an IPv6 network find their address and router by
themselves:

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

* All IPv6 prefixes of the interface are told. `prefix` selects some, and sets lifetimes.
* Hosts only choose an address in a `/64`. `no-autonomous` tells another prefix without
  that.
* `default-lifetime 0` tells the prefix, but not that this is a default router. With
  several routers, `preference` says which one hosts should use.
* `managed` and `other-config` send hosts to a DHCPv6 server. This router is none, but can
  pass the questions on to one.
* When it is removed from the configuration, hosts are told that this router is none any
  more. They keep their addresses and name servers until the lifetimes end.
* A message has room for 896 bytes: a prefix needs 32, a name server 16, and a search
  domain two more than its characters.
* `show interfaces router-advertisement` tells where they are sent.
* It works on `ethN`, `bondN`, `bridgeN`, `l2tpN`, `vxlanN` and their units. In a [routing instance](vrf.md), the interface decides:
  the statement is always here.
* There is nothing like it for IPv4.

### DHCP relay

Hosts ask for an address with messages that no router passes on. A relay does, to DHCP
servers on other networks:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.2/24;
        }
    }
    eth1 {
        family inet {
            address 10.1.0.1/24;
        }
        family inet6 {
            address 2001:db8:1::1/64;
        }
    }
}
protocols {
    dhcp-relay {
        interface eth1 {
            server [ 192.0.2.67 2001:db8::67 ];
        }
    }
}
```

* It works on `ethN`, `bondN`, `bridgeN`, `l2tpN`, `vxlanN` and their units. With a tunnel or a
  bridge, hosts at the other ends can ask the servers, too.
* All servers are asked. Those with an IPv4 address get DHCPv4, the others DHCPv6.
* The server needs a route back to the address of the interface, and learns from it which
  network the host is in. It is the first one of each family.
* The server also gets the name of the interface: option 82, or the Interface-ID of DHCPv6.
* Servers in another [routing instance](vrf.md) need `routing-instance` and a
  `local-address` there. For IPv4, the server must then know the link selection of RFC 3527.
* Only hosts on the cable are served. Messages that went through another relay are dropped,
  and so are those of switches that add option 82 (DHCP snooping).
* Answers count only if they come from the address that was asked. If they arrive on an
  interface with a relay, the route to the server has to lead there.
* Questions for the leases of others are not passed on, and neither is the registration of
  IPv6 addresses (RFC 9686).
* Hosts with an IPv4 address renew it at the server directly, so they need a route there.
  Without one, they ask through the relay again shortly before the address expires.
* If several interfaces have the same `local-address`, the server must repeat option 82 in
  its answers. Most do.
* With DHCPv6, prefixes can be delegated too, but the router adds no route for them.
* `show dhcp relay` and the metric `axion_dhcp_relay_messages_total` count messages.
* If you write an [input filter](firewall.md) that discards by default, accept UDP to the
  ports 67 and 547.
