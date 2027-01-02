# Bundles and bridges

A bundle makes several cards one interface. A bridge connects interfaces on layer 2, like a
switch.
All statements are in the [reference](reference/configuration.md#interfaces).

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
bond0
  State:     up for 2h
  Changes:   1, the last 2h ago
  Instance:  default
  Type:      bond, MTU 1500
  Bundle:    LACP, fast, at least 1 working
  Partner:   02:00:5e:00:53:01
    eth1:    active, 0 failures
    eth2:    no link, 1 failures
```

The metric `axion_bundle_member_active` is 1 for members that carry traffic.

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
bridge1
  State:        up for 2h
  Changes:      1, the last 2h ago
  Description:  Office, both sites
  Instance:     default
  Type:         bridge, MTU 1500
    eth2.100:   forwarding
    vxlan10:    forwarding, isolated from other tunnels
```
