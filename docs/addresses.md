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
