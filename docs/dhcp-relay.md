# DHCP relay

Hosts request addresses with messages that are not routed. A DHCP relay forwards them to DHCP
servers on other networks, for IPv4 and IPv6. The router itself is not a DHCP server. All
statements are in the [reference](reference/configuration.md#protocols).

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

The router forwards each request to all configured servers: DHCPv4 to those with an IPv4 address,
and DHCPv6 to those with an IPv6 address.

Configure the servers as follows:

* The server needs a route back to the address of the interface. This is the first address of each
  family, and identifies the network of the host.
* The server also receives the interface name, as option 82 in DHCPv4 and as Interface-ID in
  DHCPv6.

## Verification

`show dhcp relay` and the metric `axion_dhcp_relay_messages_total` count the relayed messages.

If hosts do not get an address:

| Check | Reason |
|---|---|
| `input` filter | A filter that discards by default must accept UDP to the ports 67 and 547 |
| Route from the server | The server replies to the address of the interface where the request arrived |
| Route to the server | Replies are only accepted from the configured server address. If they arrive on an interface with a relay, the route to the server must lead through this interface |
| Other relays | Messages that passed another relay are dropped, and so are messages of switches that add option 82 (DHCP snooping) |

## Options and limitations

* **Interfaces:** `ethN`, `bondN`, `bridgeN`, `l2tpN`, `vxlanN`, and their units. With a tunnel or
  a bridge, hosts at the remote ends can also reach the servers.
* **Servers in another routing instance** (see [VRF](vrf.md)) require `routing-instance` and a
  `local-address` in that instance. For IPv4, the server must support the link selection of RFC
  3527.
* **Renewals:** IPv4 hosts renew their lease directly at the server, so they need a route to it.
  Without one, they use the relay again shortly before the lease expires.
* **Several interfaces with the same `local-address`** require a server that returns option 82 in
  its replies. Most servers do.
* **Prefix delegation:** DHCPv6 can delegate prefixes, but the router does not add routes for them.
* **Blocked messages:** queries for the leases of other hosts, and the registration of IPv6
  addresses (RFC 9686), are not forwarded.
