# DHCP relay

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
