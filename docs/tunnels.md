# Tunnels

Point-to-point and multipoint connections through other networks. All statements are in the
[reference](reference/configuration.md#interfaces).

* [Tunnel types](#tunnel-types): comparison
* [WireGuard](#wireguard): encrypted, layer 3
* [GRE and IPIP](#gre-and-ipip): unencrypted, layer 3
* [L2TPv3](#l2tpv3): unencrypted, Ethernet between two routers
* [VXLAN](#vxlan): unencrypted, Ethernet between several routers
* [MTU and TCP MSS](#mtu-and-tcp-mss): avoid fragmentation and hanging connections

## Tunnel types

| Type | Carries | Encryption | Use |
|---|---|---|---|
| WireGuard | IPv4, IPv6 | Yes | Connections between sites over the internet |
| GRE, IPIP | IPv4, IPv6 | No | Remote ends without WireGuard, such as scrubbing services and tunnel brokers |
| L2TPv3 | Ethernet | No | One Ethernet connection between two routers |
| VXLAN | Ethernet | No | One Ethernet network between several routers |

**Only WireGuard encrypts and authenticates.** With the other types, anyone who can send packets
with the source address of the remote end can send packets into the tunnel. For L2TPv3, they also
need the session ID and the `cookie`. Use these types in trusted networks, or through WireGuard.

## WireGuard

`request wireguard generate-keypair` generates a key pair. Configure the private key on this
router, and the public key at the remote end:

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

* `allowed-ips` is a filter and does not add routes. To run BGP over the tunnel, allow all
  addresses as shown, and let BGP or [static routes](static.md) select the traffic.
* `persistent-keepalive` keeps the mapping in a NAT device open if this end is behind NAT.
* Each tunnel requires its own `listen-port`, even in different routing instances.
* An [input filter](firewall.md) that discards by default must accept UDP to the `listen-port`.

`show wireguard` lists the peers with their last handshake, and shows whether the interface is up
and has its source address. `show wireguard wg0` also prints the public key of this router.

### Source address and routing instance

A tunnel has two sides: the tunnel interface with the traffic inside, and the encrypted packets
between the routers. `interface wg0` in a [routing instance](vrf.md) applies to the traffic inside.
These statements under `wireguard` apply to the encrypted packets:

| Statement | Meaning |
|---|---|
| `routing-instance` | Instance that sends and receives the encrypted packets. Default: the default instance. Requires a `listen-port` |
| `local-address` | Source address, at most one for each family. It must be configured on an interface of that instance |
| `local-interface` | Use the first configured address of each family on this interface. Addresses from DHCP are not considered |

This tunnel is transported through the instance `uplink`, and its traffic belongs to the instance
`customers`:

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

* Without a source address, the router uses the address of the interface with the route to the
  peer. In the default instance, it replies to a peer from the address that the peer has contacted.
  In other instances, it does not. If peers connect to a loopback address there, configure it as
  the source address.
* With a source address, all packets use it, including replies. Peers behind a firewall or NAT must
  use this address as their `endpoint`.
* The source address does not select the path. The routes of the instance do.

## GRE and IPIP

GRE and IPIP add a header to each packet, without encryption or authentication. The `key` of GRE is
an identifier that is sent in clear text. It is not a password.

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

| Statement | Meaning |
|---|---|
| `remote-address` | Remote end, IPv4 or IPv6. This selects the protocol that carries the tunnel |
| `local-address`, `local-interface` | Source address, as for [WireGuard](#source-address-and-routing-instance). Required over IPv6. Over IPv4, the route determines it by default, which usually selects the address of the outgoing interface, and the tunnel accepts packets to any address of the router |
| `routing-instance` | Instance that carries the tunnel. Default: the default instance |
| `key` | Distinguishes several GRE tunnels between the same addresses. Must be the same at both ends |

Both types carry IPv4 and IPv6, over either protocol. Other systems use different names for `ipip`
over IPv4: IPIP (protocol 4) for IPv4 inside, and SIT or 6in4 (protocol 41) for IPv6 inside.

* **The tunnel interface is up as soon as it is configured**, whether the remote end responds or
  not. GRE keepalives are not supported. Use BGP, with BFD if required, to detect a failure.
* The route to the `remote-address` must not lead into the tunnel itself. This happens if the
  remote end advertises a more specific route to its own address through the tunnel. Filter this
  route, or carry the tunnel in another instance.
* `ipip` tunnels over IPv4 to the same `remote-address` cannot be in the default instance and in
  another instance at the same time.
* A change of an address or the key recreates the tunnel.
* The control plane protection only accepts these protocols from a configured `remote-address`.

## L2TPv3

An L2TPv3 session carries Ethernet frames between two routers. The interface behaves like an
Ethernet port with a cable to the remote end: it supports [units](interfaces.md#vlans), DHCP, and
router advertisements. Both ends are configured statically, without a control protocol. L2TPv3 does
not encrypt or authenticate. A `cookie` only stops those who send packets
blindly. It is not encryption or authentication.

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

| Statement | Meaning |
|---|---|
| `encapsulation` | `ip` uses protocol 115. `udp` also works through NAT, if the translated address and port are fixed. The remote end must configure them as `remote-address` and `remote-port` |
| `remote-address` | Remote end, IPv4 or IPv6 |
| `local-address`, `local-interface` | Source address, as for [WireGuard](#source-address-and-routing-instance). One of them is required. It cannot be on another L2TP interface |
| `local-port`, `remote-port` | UDP ports for `udp`. Default: 1701 |
| `routing-instance` | Instance that carries the tunnel. Default: the default instance |
| `tunnel-id`, `session-id` | IDs of this end |
| `remote-tunnel-id`, `remote-session-id` | IDs of the remote end |
| `cookie` | 8 or 16 hexadecimal digits that received packets must contain |
| `remote-cookie` | The same for sent packets |
| `l2-specific-sublayer` | Add 4 bytes before each frame. Must be the same at both ends, or no traffic passes |

The `remote-` values must match the `tunnel-id`, `session-id`, and `cookie` of the remote end. On
Linux, `cookie` is the remote cookie and `peer_cookie` the local one, and `ip l2tp` uses the
sublayer unless you specify `l2spec_type none`.

Interfaces with the same `tunnel-id` are sessions of one tunnel and require identical tunnel
settings. A `session-id` must be unique on the router.

* The interface is up as soon as it is configured, whether the remote end responds or not.
* The MAC address is derived from the addresses and IDs of the tunnel, and is therefore permanent.
  `mac-address` overrides it.
* A change in the `l2tp` section recreates the session. A restart of the management daemon, for
  example after a crash, recreates all sessions, because the kernel only keeps them while the
  daemon runs. With `dhcp`, the router then requests an address again. Traffic between other
  interfaces is not affected.
* The control plane protection only accepts packets from the configured `remote-address` with the
  correct `session-id`.
* Dynamically negotiated tunnels and sessions (the control protocol), L2TPv2, and PPP are not
  supported.

## VXLAN

VXLAN connects several routers to one Ethernet network over any IP network. The interface behaves
like an Ethernet port: it supports [units](interfaces.md#vlans), DHCP, and router advertisements.
All ends are configured statically, without multicast. VXLAN does not encrypt or authenticate. This
is the first of three routers:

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

The other routers use their own addresses, and list the addresses of the other two as
`remote-address`. Every router needs all others, because none forwards packets between two remote
ends.

| Statement | Meaning |
|---|---|
| `vni` | Network identifier, the same at all ends. It is independent of the number in the interface name |
| `remote-address` | Remote ends, either all IPv4 or all IPv6 |
| `local-address`, `local-interface` | Source address, as for [WireGuard](#source-address-and-routing-instance). One of them is required. The remote ends configure it as `remote-address` |
| `port` | UDP port, the same at all ends. Default: 4789 |
| `routing-instance` | Instance that carries the network. Default: the default instance |

The equivalent configuration of the second router on Linux:

```
ip link add vxlan10 mtu 1450 type vxlan id 10 dstport 4789 local 198.51.100.1
bridge fdb append 00:00:00:00:00:00 dev vxlan10 dst 192.0.2.1
bridge fdb append 00:00:00:00:00:00 dev vxlan10 dst 203.0.113.1
ip address add 10.0.0.2/24 dev vxlan10
ip link set vxlan10 up
```

* Broadcasts and packets to unknown hosts are sent to all remote ends. The router learns from
  received packets which host is behind which end, up to 8192 per interface. `show mac-addresses`
  lists them.
* The interface is always up, whether the remote ends respond or not.
* Adding or removing a `remote-address` does not interrupt the others. Any other change in the
  `vxlan` section recreates the interface. With `dhcp`, the router then requests an address again.
* Two interfaces can only have the same `vni` if they use different ports, even in different
  routing instances.
* An interface in the default instance and one in another instance also require different ports,
  unless one uses IPv4 and the other IPv6.
* The MAC address is derived from the source address and the identifiers of the network, and is
  therefore permanent. `mac-address` overrides it.
* To connect the network to an Ethernet port, add both to a [bridge](bridges.md#bridging).
* EVPN (learning of hosts through BGP) is not supported.

## MTU and TCP MSS

The default `mtu` of a tunnel assumes that the path between the ends carries packets of 1500 bytes:

| Type | Over IPv4 | Over IPv6 |
|---|---|---|
| `wg` | 1420 | 1420 |
| `gre` | 1476 | 1456 |
| `gre` with a `key` | 1472 | 1452 |
| `ipip` | 1480 | 1460 |
| `l2tp` with `encapsulation ip` | 1462 | 1442 |
| `l2tp` with `encapsulation udp` | 1450 | 1430 |
| `vxlan` | 1450 | 1430 |

* Both ends require the same `mtu`.
* L2TPv3 and VXLAN: subtract 4 bytes for each VLAN tag of a unit. L2TPv3: also subtract the length
  of the longer cookie (4 or 8 bytes), and 4 bytes for the sublayer. The default accounts for
  these.
* **Fragmentation:** GRE and IPIP packets are never fragmented on the path. L2TPv3 and VXLAN with a
  larger `mtu`, such as 1500, send large packets in two fragments. This works, but is slow, and
  some VXLAN devices do not accept fragments.
* If the path has a smaller MTU, lower the `mtu` of the tunnel.
  [`ping path-mtu`](troubleshooting.md#path-mtu) measures it.
* `firewall clamp-mss wg0` lowers the TCP segment size of connections through the tunnel. This
  prevents connections that establish and then hang.
