# Interfaces

| Name | Kind |
|---|---|
| `eth0`, `eth1`, ... | Network cards |
| `eth0.100`, ... | Units of a card, for [VLANs](#vlans) |
| `bond0`, ... | Several cards as one, see [Bundles](#bundles). They have units, too |
| `bridge1`, ... | Interfaces that are connected on layer 2, see [Bridges](#bridges). They have units, too. Up to 4 digits |
| `dum0`, ... | Dummy interfaces, for addresses that are always up (loopbacks). Up to 12 digits |
| `wg0`, ... | WireGuard tunnels. Up to 13 digits, such as the AS number of the peer: `wg4242420207` |
| `l2tp1`, ... | [L2TPv3 sessions](#l2tpv3), with units like a card. Up to 4 digits. There is no `l2tp0` |
| `vxlan1`, ... | [VXLAN](#vxlan), with units like a card. Up to 4 digits. There is no `vxlan0` |
| `gre1`, ... | [GRE tunnels](#gre-and-ipip). Up to 12 digits. There is no `gre0` |
| `ipip1`, ... | [IPIP tunnels](#gre-and-ipip). Up to 11 digits. There is no `ipip0` |

A name belongs to a PCI slot. At the first start, cards are numbered in the
order of their slots; from then on a slot keeps its name, across reboots,
kernel upgrades and replaced cards. A new card gets the lowest free number and
never renames the others. `show interfaces eth0` prints the slot.

Interfaces that are not configured are down. Configured ones without `disable`
are up.

```axion
interfaces {
    eth0 {
        description "Provider";
        mtu 1500;
        family inet {
            address 192.0.2.10/24;
        }
        family inet6 {
            address 2001:db8:1::10/64;
        }
    }
    eth1 {
        description "Internet exchange";
        mac-address 02:00:5e:10:00:01;
        speed 1g;
        duplex full;
        shaping-rate 500m;
        family inet {
            address 198.51.100.7/24;
        }
    }
    dum0 {
        family inet {
            address 203.0.113.1/32;
        }
        family inet6 {
            address 2001:db8:ffff::1/128;
        }
    }
}
```

`mac-address` replaces the address of the card. Many providers drop packets
from addresses they did not assign. `speed` turns negotiation off; virtual
cards ignore it or refuse it.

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

## VLANs

Packets with a VLAN tag belong to a `unit` of the card. `vlan-id` is for one tag,
`vlan-tags` for two of them (QinQ).

```axion
interfaces {
    eth1 {
        description "Trunk";
        unit 100 {
            description "Internet exchange";
            vlan-id 100;
            family inet {
                address 198.51.100.7/24;
            }
            family inet6 {
                address 2001:db8:100::7/64;
            }
        }
        unit 200 {
            description "Customer at the carrier";
            vlan-tags {
                outer 0x88a8.200;
                inner 100;
            }
            family inet {
                address 203.0.113.1/30;
            }
        }
    }
}
routing-instances {
    customer {
        interface eth1.200;
    }
}
```

* Everywhere else, `unit 200` of `eth1` is the interface `eth1.200`: in filters,
  NAT, BGP, routing instances and commands.
* The number of a unit is yours to choose, from 0 to 9999. It is customary to use
  the VLAN ID, but it means nothing: a customer who moves to another VLAN keeps the unit,
  and all that refers to it.
* `outer` can have a TPID in front of the VLAN ID, the kind of tag. Without one it
  is `0x8100` (802.1q). Many carriers want `0x88a8` (802.1ad); ask them. For a single tag of
  that kind, leave out `inner`.
* A VLAN ID with units for its inner tags cannot also have a unit of its own.
* A unit has its own addresses, DHCP, shaping and description, and can be in another
  [routing instance](vrf.md) than its card. What it shares with the card is
  `mac-address`, `speed` and `duplex`, and if the card is disabled, its units are down.
* Packets without a tag belong to the card itself: its addresses are outside of
  units, there is no `unit 0` for them.
* The MTU is that of the card unless configured, and cannot be larger. It does
  not count the tags, 4 bytes each. If large packets get lost with two tags, a
  switch or the hypervisor on the way does not allow for them: set `mtu 1496`.
* A change of the tags interrupts the unit.
* The virtual network of most providers drops packets with tags. VLANs are for
  hosts where you decide about the network, and for real hardware.

## Bundles

Several cables to the same switch or router work as one interface, for more bandwidth and
because one of them may fail:

```axion
interfaces {
    bond0 {
        bundle {
            member [ eth1 eth2 ];
            lacp-rate fast;
        }
        family inet {
            address 192.0.2.1/24;
        }
        unit 100 {
            vlan-id 100;
            family inet6 {
                address 2001:db8:100::1/64;
            }
        }
    }
    eth1 {
        description "switch1 port 7";
    }
}
```

* Everything that `ethN` can have belongs to `bond0`: addresses, units, `mtu`,
  `mac-address`, `shaping-rate`, the routing instance. A member itself can only have
  `description`, `speed`, `duplex`, `offload` and `disable`, which takes it out of use.
* Both sides have to be configured. They ask each other with LACP (802.3ad), so that a cable
  that leads somewhere else, or to a dead switch with a signal, is not used. If nobody
  answers on any of them, the bundle is down.
  `lacp-rate fast` notices that after 3 seconds, `slow`, the default, after 90. A cable
  without a signal is noticed at once with both.
* `lacp-passive` waits for the other side to begin. One of the two has to be active.
* `no-lacp` is for switches that do not speak it. All members with a signal are then used.
* `minimum-members` takes the whole bundle down if fewer work, for routers that have a
  better way then. It needs LACP.
* Packets are spread by address and port. Those of one connection use the same cable, so a
  single one is never faster than that.
* The bundle has the MAC address of its first member, unless `mac-address` says otherwise.
* Members can be added and removed while it works. Another first one changes the MAC
  address, which neighbors notice. Turning LACP on or off, or changing how
  it is spoken, makes a new bundle and interrupts it for some seconds.
* LACP needs the speed of a card, which virtio cards do not know. Members get `10g` then,
  unless `speed` says otherwise. The bridge of a hypervisor does not pass LACP on.
* To move the interface that you are connected through, use `commit confirmed`.
* Firewall, NAT, routing and everything else refer to `bond0`. Only LLDP belongs to the
  members.
* In a container, the kernel of the host needs the module `bonding`, and the cards have to
  belong to the container. Load it there with `max_bonds=0`. With an older kernel, the
  bundle stays up if nobody answers.

```
axion> show interfaces bond0
bond0: enabled, link is up (last change 2h ago, 1 changes)
  Type:         bond, MTU 1500
  Bundle:       LACP, fast, at least 1 working
  Partner:      02:00:5e:00:53:01
    eth1:       active, 0 failures
    eth2:       no link, 1 failures
```

The metric `axion_bundle_member_active` is 1 for members that carry traffic.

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
* `show wireguard` shows the last handshake of each peer.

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
cable to the other end: it has [units](#vlans), DHCP and router advertisements. Both ends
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
interface is like a network card in it: it has [units](#vlans), DHCP and router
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
* To connect the network to a card, make both members of a [bridge](#bridges).
* Learning hosts through BGP (EVPN) is not supported.

## Bridges

A bridge connects interfaces on layer 2, like the ports of a switch. This router connects a
VLAN on its card with the same network at another site:

```axion
interfaces {
    eth1 {
        family inet {
            address 192.0.2.1/24;
        }
    }
    eth2 {
        unit 100 {
            vlan-id 100;
        }
    }
    vxlan10 {
        vxlan {
            vni 10;
            local-interface eth1;
            remote-address 198.51.100.1;
        }
    }
    bridge1 {
        description "Office, both sites";
        bridge {
            member eth2.100;
            member vxlan10;
        }
        family inet {
            address 10.0.0.1/24;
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

The other site has the same with its own addresses, such as `10.0.0.2/24`.

* Members can be `ethN`, `bondN`, `l2tpN`, `vxlanN` and their units. Addresses, units, `mtu`,
  `mac-address` and the routing instance belong to the bridge. Everything else in the
  configuration refers to `bridge1`, too.
* **Without `family`, the router is not a part of the network.** It connects the members, and
  drops what is sent to itself. Units of the bridge can still have addresses.
* All members have the `mtu` of the bridge, 1500 if it is missing. In tunnels, large packets
  then travel in two parts, which is slow. If the network between the sites allows larger
  ones, raise the `mtu` of the card there.
* VLAN tags stay as they are.
* Members can be added and removed while it works. The bridge keeps its MAC address, which is
  made up from those of all network cards. Two virtual machines whose only card has the same
  default address need a `mac-address` for the bridge.
* `shaping-rate` of a member limits what is sent there. That of the bridge is only for
  packets of the router itself and those that it routes.
* To move the interface that you are connected through, use `commit confirmed`. If its address
  returns from a bridge to the card, neighbors may need some seconds to notice.
* In containers, the host needs the modules `bridge` and `nft_meta_bridge`.

### What the members can do to each other

**Whoever is behind one member is in the same network as all others.** The firewall does not
see packets between members, and there is no protection from forged router advertisements,
DHCP servers or addresses. Only connect networks that trust each other.

| | |
|---|---|
| `mac-limit` | How many hosts the bridge remembers, 8192 if it is missing. Packets to others go to all members |
| `member eth2 { mac-limit 10; }` | Packets of more hosts behind this member are dropped, until one has been silent for 5 minutes |
| `flood-rate` | Broadcasts and multicasts per second that each member may send, 1000 if it is missing. Raise it for television over multicast |
| `between-tunnels` | Pass packets from one tunnel to another |

Packets from one `l2tpN` or `vxlanN` do not go to another one. With tunnels between all sites,
they would go in circles. For a star, whose sites have a tunnel only to the center, set
`between-tunnels` there, and only there.

**There is no spanning tree.** If two sites have a second connection on layer 2, or a cable
leads back to the same switch, packets go in circles until the loop is removed. They can
fill the connections and occupy the processor. `flood-rate` keeps broadcasts from
multiplying, so that the router can still be managed. Afterwards, some hosts may not be
reached for some seconds, until they send something. Messages of the spanning tree of
switches pass through the bridge, so that switches at both ends can find it.

### Virtual machines

A hypervisor often drops packets from MAC addresses that it does not know, and gives a card
only those for its own. On the card that is a member, allow both: "promiscuous mode" and
"forged transmits" in VMware, "MAC address spoofing" in Hyper-V. In Proxmox, turn off the
MAC filter of its firewall. Most clouds do not allow it.

```
axion> show interfaces bridge1
bridge1: enabled, link is up (last change 2h ago, 1 changes)
  Description:  Office, both sites
  Type:         bridge, MTU 1500
    eth2.100:   forwarding
    vxlan10:    forwarding, isolated from other tunnels
```

## Shaping

`shaping-rate 500m` limits what an interface sends. Use it slightly below what
you pay for: the queue is then here, where it is managed well, and not in a
device of the provider that drops packets at random.

[QoS](qos.md) describes how to choose what goes first, and classes with rates of their own,
with examples.

The queue ([CAKE](https://man7.org/linux/man-pages/man8/tc-cake.8.html)) shares
the rate fairly between hosts and flows, keeps delays short, and lets packets
marked as important go first. BGP packets are marked this way.
`show interfaces eth1` shows what is queued and dropped.

Received traffic cannot be shaped: it has already used the line. See
[Firewall](firewall.md) for what protects the router itself.

## What the network card does

Cards check and calculate checksums, split and join packets, and spread what
arrives over several queues, each with a processor of its own. Drivers turn on what
they can, so there is normally nothing to configure. `show interfaces eth0 offload`
shows it. All packets of one connection use the same queue.

If a driver or a virtual machine has a bug, or the defaults do not fit:

```axion
interfaces {
    eth0 {
        offload {
            no-transmit-checksum;
            no-receive-merge;
            no-transmit-segmentation;
            queues 4;
            ring-size 1024;
        }
    }
}
```

| | |
|---|---|
| `no-receive-checksum` | The processor checks received packets. Virtual cards often cannot turn this off |
| `no-transmit-checksum` | The processor calculates the checksums of sent packets. The card then cannot split packets either |
| `no-receive-merge` | Do not join received packets of a connection (GRO, LRO) |
| `no-transmit-segmentation` | Do not split large packets on sending (TSO, GSO) |
| `queues` | More than the router has processors are of no use |
| `ring-size` | Packets that wait in each queue. More of them survive a burst, and need memory. Some drivers round it, others only take powers of two |

* A card that cannot do what is configured fails the commit. If this happens when the router
  starts, such as with another card, the interface works without it.
* Without a statement, the card gets back what it had before.
* Many cards lose the link for a moment when `queues` or `ring-size` change. Other
  commits do not touch them.

## LLDP

Which switch and port does this cable go to? LLDP tells, if both sides use it:

```axion
protocols {
    lldp {
        interface all;
        interface eth1 {
            receive-only;
        }
    }
}
```

```
axion> show lldp neighbors
Interface  Port                      System     Description   Valid for
eth0       TenGigabitEthernet1/0/24  switch1    edge1 uplink  1m40s
```

`show lldp neighbors detail` also has the description and addresses of the system.

**It is off by default**, because it tells whoever is on the cable what this router is.
On ports of exchanges, providers and customers, leave it off, or use `receive-only`, which
sends nothing.

* The other side learns the name of the port, a hardware address that is the same on all
  ports, and the host name.
  `send` replaces the host name: with `port-description`, the description of the interface,
  with `software-version`, with several of them, or with `none`.
* `management-address` adds addresses under which this router can be managed.
* `interface all` means all network cards, also those that are added later. What an
  interface says itself takes precedence, such as `disable`.
* It belongs to the cable: members of a bundle speak it each, and there is none for VLANs, tunnels and routing instances.
* What others say is not verified, and is believed for an hour at most. Up to 8 neighbors
  for each interface are kept. The metric `axion_lldp_neighbors` counts them.
* Some network cards, such as those of Intel with the drivers `i40e` and `ice`, answer LLDP
  themselves. Then neither side sees this router until that is turned off in the card.
* Hypervisors and bridges do not pass it on. A virtual machine sees the switch only with a
  card of its own (PCI passthrough).

## State

```
show interfaces                  all: rates, errors and drops (in/out), description
show interfaces addresses        one line for each address
show interfaces router-advertisement  where hosts are told about this router
show interfaces eth0             errors, drops, driver, slot, speed
show interfaces eth0 offload     work of the card, queues, processors
show interfaces eth0 pluggables  type, light levels and temperature of its module
show interfaces pluggables       the same for all interfaces
show neighbors                   ARP and ND
show mac-addresses [bridge1]     Hosts behind members of bridges and ends of VXLAN
show lldp neighbors              the other ends of cables
monitor interfaces [eth0]        live bandwidth
```

Modules need real hardware whose driver can read them. As that is slow on some cards, they
are read once a minute, and when the link changes. Everything shows the last reading, and
how old it is. Empty cages are tried every ten minutes, when the link changes, and once a
minute while somebody looks.

Metrics have the same:
`axion_pluggable_rx_power_dbm`, `tx_power_dbm` and `bias_milliamperes` for each lane,
`temperature_celsius`, `voltage_volts`, and the limits of the vendor in
`axion_pluggable_limit`.
