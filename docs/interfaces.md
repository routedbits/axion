# Interfaces

| Name | Kind |
|---|---|
| `eth0`, `eth1`, ... | Network cards |
| `eth0.1`, ... | [VLANs](#vlans) on `eth0` |
| `eth0.1.1`, ... | VLANs inside of the VLAN `eth0.1` (QinQ) |
| `dum0`, ... | Dummy interfaces, for addresses that are always up (loopbacks) |
| `wg0`, ... | WireGuard tunnels |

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
* Name servers from DHCP are used if `system name-server` is not set.
* Learned routes have the lowest preference: static and BGP routes for the same
  prefix win. They are never advertised to BGP neighbors.
* An MTU sent by the server is not used. Set `mtu` if your provider needs a
  smaller one, such as 1460 at Google Cloud.
* Restarting the management daemon does not lose the address.
* If you write an [input filter](firewall.md) that discards by default, accept
  ICMPv6, and UDP from port 547 to 546 for DHCPv6.

It works in [routing instances](vrf.md) too.

## VLANs

`eth1.1` is a part of `eth1`, and its `vlan` section says which tag belongs to
it. For two tags (QinQ), `eth1.2.1` is a part of `eth1.2` in the same way: each
of them has its own tag.

```axion
interfaces {
    eth1 {
        description "Trunk";
    }
    eth1.1 {
        description "Internet exchange";
        vlan {
            id 100;
        }
        family inet {
            address 198.51.100.7/24;
        }
        family inet6 {
            address 2001:db8:100::7/64;
        }
    }
    eth1.2 {
        description "Carrier";
        vlan {
            id 200;
            protocol 802.1ad;
        }
    }
    eth1.2.1 {
        description "Customer 100 at the carrier";
        vlan {
            id 100;
        }
        family inet {
            address 203.0.113.1/30;
        }
    }
}
routing-instances {
    customer {
        interface eth1.2.1;
    }
}
```

* The numbers in the name are yours to choose, from 0 to 9999. They can be the
  same as the tag, but mean nothing: a customer who moves to another tag keeps
  the interface, and with it filters, BGP sessions and instances that refer to it.
* What a VLAN is a part of must be configured too, even if it is empty. If it is
  disabled, its VLANs are down.
* A VLAN can do what a card can, except for `mac-address`, `speed` and `duplex`:
  addresses, DHCP, shaping, filters, BGP. It can be in another
  [routing instance](vrf.md) than its card. Packets without a tag belong to the card.
* `protocol` is the kind of tag. The default `802.1q` is what switches use.
  For two tags, many carriers want `802.1ad` for the outer one; ask them. A
  change of the protocol or the ID interrupts the VLAN and those inside.
* The MTU is that of the card unless configured, and cannot be larger. It does
  not count the tags, 4 bytes each. If large packets get lost with two tags, a
  switch or the hypervisor on the way does not allow for them: set `mtu 1496`.
* Names have up to 15 characters.
* The virtual network of most providers drops packets with tags. VLANs are for
  hosts where you decide about the network, and for real hardware.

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

## Shaping

`shaping-rate 500m` limits what an interface sends. Use it slightly below what
you pay for: the queue is then here, where it is managed well, and not in a
device of the provider that drops packets at random.

The queue ([CAKE](https://man7.org/linux/man-pages/man8/tc-cake.8.html)) shares
the rate fairly between hosts and flows, keeps delays short, and lets packets
marked as important go first. BGP packets are marked this way.
`show interfaces eth1` shows what is queued and dropped.

Received traffic cannot be shaped: it has already used the line. See
[Firewall](firewall.md) for what protects the router itself.

## State

```
show interfaces                  all, with rates
show interfaces eth0             errors, drops, driver, slot, speed
show interfaces optics           light levels, temperature of SFP modules
show neighbors                   ARP and ND
monitor interfaces [eth0]        live bandwidth
```

Optics need real hardware whose driver supports them.
