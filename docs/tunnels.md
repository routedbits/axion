# Tunnels

Connections through other networks. Only WireGuard encrypts.
All statements are in the [reference](reference/configuration.md#interfaces).

* [WireGuard](#wireguard): encrypted, between sites and people
* [GRE and IPIP](#gre-and-ipip): plain, to other routers
* [L2TPv3](#l2tpv3): one Ethernet cable through a network
* [VXLAN](#vxlan): one Ethernet network between many

## WireGuard

`request wireguard generate-keypair` prints a pair. The private key goes here,
the public one to the other side.

```axion
interfaces {
    wg0 {
        description "Tunnel to edge2";
        family inet {
            address 10.99.0.1/30;
        }
        family inet6 {
            address fd00:99::1/64;
        }
        wireguard {
            private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=;
            listen-port 51820;
            peer edge2 {
                public-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=;
                endpoint 198.51.100.20:51820;
                allowed-ips [ 0.0.0.0/0 ::/0 ];
                persistent-keepalive 25;
            }
        }
    }
}
firewall {
    clamp-mss wg0;
}
```

* `allowed-ips` is a filter, not a route. For BGP over the tunnel, allow
  everything as above and let BGP and static routes decide.
* The MTU is 1420 unless configured. `clamp-mss` lowers the segment size of TCP
  connections through the tunnel, which avoids hanging connections.
* `show wireguard` shows the last handshake of each peer, and whether the interface is up and has
  its source address. `show wireguard wg0` also shows the public key of this router.

### Which way the encrypted packets go

A tunnel has two sides: the interface with the traffic inside, and the encrypted
packets between the routers. `interface wg0` in a [routing instance](vrf.md) is
about the inside. The settings for the encrypted packets are part of the tunnel:

```axion
interfaces {
    eth1 {
        family inet {
            address 192.0.2.2/24;
        }
    }
    dum0 {
        family inet {
            address 198.51.100.1/32;
        }
    }
    wg0 {
        family inet {
            address 10.99.0.1/30;
        }
        wireguard {
            private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=;
            listen-port 51820;
            routing-instance uplink;
            local-interface dum0;
            peer edge2 {
                public-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=;
                endpoint 203.0.113.20:51820;
                allowed-ips [ 0.0.0.0/0 ::/0 ];
            }
        }
    }
}
routing-instances {
    uplink {
        interface [ eth1 dum0 ];
    }
    customers {
        interface wg0;
    }
}
```

| | |
|---|---|
| `routing-instance` | Where the encrypted packets are sent and accepted, the default instance if it is missing. Needs a `listen-port` |
| `local-address` | Their source address, at most one for IPv4 and one for IPv6. It must be on an interface of that instance |
| `local-interface` | Takes the first configured address of each family from this interface instead. Addresses from DHCP do not count |

* Without a source address, that of the interface with the route to the peer is used.
  In the default instance, a peer that has sent to another address of the router gets
  its answers from there. In other instances it does not: if peers connect to a
  loopback address, set it as the source.
* With one, all packets have it, answers included. Peers behind a firewall or
  NAT must use this address as their `endpoint`.
* The source does not decide which way the packets go, the routes of the
  instance do.
* Each tunnel needs a `listen-port` of its own, also in different instances.

## GRE and IPIP

These tunnels put a header in front of each packet and nothing else. They are for
other ends that do not speak WireGuard, such as scrubbing services and tunnel
brokers.

**Nothing is encrypted, and nobody proves who they are.** Whoever can send packets
with the address of the other end can send packets into the tunnel. The `key` is
a number in the clear, not a password.

```axion
interfaces {
    eth1 {
        family inet {
            address 192.0.2.2/24;
        }
    }
    gre1 {
        description "Scrubbing service";
        family inet {
            address 10.99.0.1/30;
        }
        family inet6 {
            address 2001:db8:99::1/64;
        }
        tunnel {
            remote-address 203.0.113.20;
            local-address 192.0.2.2;
            key 42;
        }
    }
    ipip1 {
        family inet6 {
            address 2001:db8:98::2/64;
        }
        tunnel {
            remote-address 203.0.113.30;
            local-interface eth1;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 192.0.2.1;
        }
    }
}
firewall {
    clamp-mss [ gre1 ipip1 ];
}
```

| | |
|---|---|
| `remote-address` | The other end, IPv4 or IPv6. This decides what carries the tunnel |
| `local-address`, `local-interface` | The source address, as for [WireGuard](#which-way-the-encrypted-packets-go). Required over IPv6. Over IPv4 it may be missing: the route decides then, usually for the address of its interface, and the tunnel accepts packets to any address of the router |
| `routing-instance` | Where the packets that carry the tunnel are sent and accepted, the default instance if it is missing |
| `key` | Tells several GRE tunnels between the same addresses apart. Both ends need the same |

Both kinds carry IPv4 and IPv6, over either of them. `ipip` over IPv4 is what
others call IPIP (protocol 4) for IPv4 inside, and SIT or 6in4 (protocol 41) for
IPv6 inside.

Both ends need the same `mtu`. The default is what fits into 1500 bytes:

| | Over IPv4 | Over IPv6 |
|---|---|---|
| `gre` | 1476 | 1456 |
| `gre` with a `key` | 1472 | 1452 |
| `ipip` | 1480 | 1460 |

* The packets that carry a tunnel are never split on the way. If there is a smaller
  MTU between the ends, set the `mtu` of the tunnel, and use `clamp-mss`.
* The link is up as soon as the tunnel exists, whether the other end answers
  or not. Keepalives of GRE are not supported. BGP, or BFD with it, notices when the
  other end is gone.
* The route to the `remote-address` must not lead into the tunnel. This
  happens if the other end announces a more specific route to its own address
  through the tunnel. Filter it, or carry the tunnel in another instance.
* `ipip` tunnels over IPv4 to the same `remote-address` cannot be in the default instance
  and in another one at once.
* After a change of the ends or the key, the tunnel is created again.
* The firewall accepts these protocols only from a configured `remote-address`.

## L2TPv3

An L2TPv3 session carries ethernet frames, so the interface is like a network card with a
cable to the other end: it has [units](interfaces.md#vlans), DHCP and router advertisements. Both ends
are configured by hand.

**Nothing is encrypted, and nobody proves who they are**, as with GRE. A `cookie` only
stops those who send packets blindly.

```axion
interfaces {
    dum0 {
        family inet {
            address 192.0.2.1/32;
        }
        family inet6 {
            address 2001:db8::1/128;
        }
    }
    l2tp1 {
        description "Customer, over UDP";
        family inet {
            address 10.0.0.1/30;
        }
        l2tp {
            encapsulation udp;
            remote-address 198.51.100.1;
            local-interface dum0;
            local-port 1701;
            remote-port 1701;
            tunnel-id 10;
            remote-tunnel-id 20;
            session-id 100;
            remote-session-id 200;
            cookie 8d1f2a6c0b7e4953;
            remote-cookie 51c09e37a2f4d86b;
        }
    }
    l2tp2 {
        description "Second site, over IP";
        l2tp {
            encapsulation ip;
            remote-address 2001:db8:1::1;
            local-interface dum0;
            tunnel-id 11;
            remote-tunnel-id 21;
            session-id 101;
            remote-session-id 201;
        }
        unit 30 {
            vlan-id 30;
            family inet {
                address 10.0.30.1/24;
            }
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 192.0.2.254;
        }
    }
}
```

| | |
|---|---|
| `encapsulation` | `ip` is protocol 115. `udp` also gets through NAT, if the address and port that it makes never change: the other end needs them as `remote-address` and `remote-port` |
| `remote-address` | The other end, IPv4 or IPv6 |
| `local-address`, `local-interface` | The source address, as for [WireGuard](#which-way-the-encrypted-packets-go). One of them is required. It cannot be on another L2TP interface |
| `local-port`, `remote-port` | For `udp`, both 1701 if they are missing |
| `routing-instance` | Where the packets that carry the tunnel are sent and accepted, the default instance if it is missing |
| `tunnel-id`, `session-id` | The numbers of this end |
| `remote-tunnel-id`, `remote-session-id` | The numbers of the other end |
| `cookie` | 8 or 16 hexadecimal digits that arriving packets must have |
| `remote-cookie` | The same for sent packets |
| `l2-specific-sublayer` | 4 more bytes in front of each frame. Both ends need the same, or nothing gets through |

`remote-tunnel-id`, `remote-session-id` and `remote-cookie` are what the other end has as
`tunnel-id`, `session-id` and `cookie`. Linux calls the remote cookie `cookie`, and the one of this end `peer_cookie`. `ip l2tp` also uses
the sublayer if you do not say `l2spec_type none`.

Several interfaces with the same `tunnel-id` are sessions of one tunnel. Everything about the
tunnel must be the same then. A `session-id` is unique on the router.

The default `mtu` is what fits into 1500 bytes, see the table. It is smaller by the length of
the longer cookie (4 or 8 bytes), by 4 for the sublayer, and by 4 for each VLAN tag of a unit.

| | Over IPv4 | Over IPv6 |
|---|---|---|
| `ip` | 1462 | 1442 |
| `udp` | 1450 | 1430 |

* With a larger `mtu`, such as 1500, packets that do not fit travel in two parts.
  This works, but is slow.
* The link is up as soon as the session exists, whether the other end answers or not.
* The MAC address is made from the addresses and numbers of the tunnel, so it stays the same.
  `mac-address` sets another one.
* After a change in this section, the session is created again. So are all of them if the
  daemon restarts, for example after a crash: the kernel keeps them only as long as
  it runs. With `dhcp`, the router asks for an address again. Forwarding between other
  interfaces goes on meanwhile.
* The firewall accepts these packets only from the configured `remote-address` with the
  right `session-id`.
* Tunnels and sessions that are negotiated (the control protocol), L2TPv2 and PPP are not
  supported.

## VXLAN

With VXLAN, several routers share one ethernet network over any IP network. The
interface is like a network card in it: it has [units](interfaces.md#vlans), DHCP and router
advertisements. All ends are configured by hand, without multicast.

**Nothing is encrypted, and nobody proves who they are.** Whoever can send packets
with the source address of another end is in the network. Use it in networks that you
trust, or through [WireGuard](#wireguard).

This is the first of three routers:

```axion
interfaces {
    dum0 {
        family inet {
            address 192.0.2.1/32;
        }
    }
    vxlan10 {
        description "Between the sites";
        family inet {
            address 10.0.0.1/24;
        }
        vxlan {
            vni 10;
            local-interface dum0;
            remote-address [ 198.51.100.1 203.0.113.1 ];
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 192.0.2.254;
        }
    }
}
```

The others have their own addresses in the same places, and the addresses of the other two
as `remote-address`. Each one needs all others: nobody passes on packets between them.

| | |
|---|---|
| `vni` | Number of the network, the same at all ends. It need not be the number in the name |
| `remote-address` | The other ends, all IPv4 or all IPv6 |
| `local-address`, `local-interface` | The source address, as for [WireGuard](#which-way-the-encrypted-packets-go). One of them is required. The other ends have it as `remote-address` |
| `port` | UDP port, the same at all ends, 4789 if it is missing |
| `routing-instance` | Where the packets that carry the network are sent and accepted, the default instance if it is missing |

On Linux, the second of them would be:

```
ip link add vxlan10 mtu 1450 type vxlan id 10 dstport 4789 local 198.51.100.1
bridge fdb append 00:00:00:00:00:00 dev vxlan10 dst 192.0.2.1
bridge fdb append 00:00:00:00:00:00 dev vxlan10 dst 203.0.113.1
ip address add 10.0.0.2/24 dev vxlan10
ip link set vxlan10 up
```

* Broadcasts and packets to unknown hosts go to all other ends. The router learns from the
  answers which host is behind which end, see `show mac-addresses`. It remembers up to 8192
  per interface.
* The default `mtu` is what fits into 1500 bytes: 1450 over IPv4, 1430 over IPv6. It is 4 less
  for each VLAN tag of a unit. All ends need the same. With a larger one, packets that do not
  fit travel in two parts. This works, but is slow, and some devices do not accept it.
* The link is always up, whether the other ends answer or not.
* Adding or removing a `remote-address` does not interrupt the others. After any other change
  in this section, the interface is created again. With `dhcp`, the router then asks for an
  address again.
* Two interfaces can have the same `vni` only with different ports, also if they are in
  different routing instances.
* An interface in the default instance and one in another instance need different ports as
  well, unless one uses IPv4 and the other IPv6.
* The MAC address is made from the source address and the numbers of the network, so it stays
  the same. `mac-address` sets another one.
* To connect the network to a card, make both members of a [bridge](bridges.md#bridges).
* Learning hosts through BGP (EVPN) is not supported.
