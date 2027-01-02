# Link aggregation and bridging

Link aggregation combines several Ethernet ports into one interface. A bridge connects interfaces
on layer 2, like a switch. All statements are in the
[reference](reference/configuration.md#interfaces).

## Link aggregation

An aggregated interface `bondN` provides more bandwidth and continues to work if a member fails.
Use it between the router and one switch or another router. Both ends must be configured:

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

All settings that an `ethN` interface can have are configured on `bond0`: addresses, units, `mtu`,
`mac-address`, `shaping-rate`, and the routing instance. Firewall, NAT, and routing refer to
`bond0` as well. A member can only have `description`, `speed`, `duplex`, `offload`, and `disable`,
which removes it from use.

| Statement | Effect |
|---|---|
| `lacp-rate` | `slow` (default) detects a silent neighbor after 90 seconds, `fast` after 3. A lost link is detected immediately with both |
| `lacp-passive` | Wait for the remote end to start LACP. At least one end must be active |
| `no-lacp` | Static aggregation, for switches without LACP. All members with a link are used |
| `minimum-members` | Take the interface down if fewer members are active, so that a better path is used. Requires LACP |

Verify the members:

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

* **LACP (802.3ad) prevents the use of a wrong port.** A member that is connected to another
  device, or to a failed switch that still provides a link, is not used. If no member receives
  LACP, the interface is down.
* **Load balancing** uses addresses and ports. All packets of one connection use the same member,
  so a single connection is never faster than one member.
* **MAC address:** the interface uses the address of its first member unless `mac-address` is set.
  If the first member changes, so does the address.
* **Changes:** members can be added and removed without an interruption. A change of the LACP
  settings recreates the interface and interrupts it for a few seconds. Use `commit confirmed` if
  you are connected through the interface.
* **Virtual machines:** virtio cards do not report a speed, which LACP requires. Members then use
  `10g` unless `speed` is set. The bridge of a hypervisor does not forward LACP.
* **Containers:** the host requires the kernel module `bonding`. Load it with `max_bonds=0`. The
  ports must belong to the container. With an older kernel, the interface stays up if the remote
  end does not respond.
* LLDP runs on the members.

## Bridging

A bridge forwards Ethernet frames between its members. This example connects a VLAN on a local port
to the same network at another site, through VXLAN:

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

The other site uses the same configuration with its own addresses, such as `10.0.0.2/24`.

* **Members** are `ethN`, `bondN`, `l2tpN`, `vxlanN`, and their units. Addresses, units, `mtu`,
  `mac-address`, and the routing instance are configured on the bridge, and the rest of the
  configuration refers to `bridge1`.
* **Without `family`, the router has no address in the network.** It forwards between the members
  and drops packets that are addressed to itself. Units of the bridge can still have addresses.
* **MTU:** all members use the `mtu` of the bridge, which is 1500 by default. Large packets in
  tunnels are then fragmented, which is slow. If the network between the sites supports larger
  packets, increase the `mtu` of the port that carries the tunnel.
* **VLAN tags** are forwarded unchanged.
* **MAC address:** the bridge derives a permanent address from the addresses of all Ethernet ports.
  Two virtual machines whose only port has the same default address require a `mac-address` on the
  bridge.
* **Shaping:** `shaping-rate` on a member limits all packets that are sent there. On the bridge, it
  only limits packets that the router sends or routes.
* **Changes:** members can be added and removed without an interruption. Use `commit confirmed` if
  you are connected through the interface. If an address moves from a bridge back to a port,
  neighbors can take a few seconds to update.
* **Containers:** the host requires the kernel modules `bridge` and `nft_meta_bridge`.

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

`show mac-addresses bridge1` lists the learned addresses and their members.

### Security and loops

**All hosts behind the members share one network.** The firewall does not filter packets between
members, and the bridge does not block rogue router advertisements, rogue DHCP servers, or spoofed
addresses. Only connect networks that trust each other.

**Spanning tree is not supported.** A second layer 2 connection between two sites, or a cable back
to the same switch, creates a loop. It can saturate links and the processor until you remove it.
`flood-rate` limits the growth of broadcasts, so that the router remains manageable. After a loop,
some hosts can be unreachable for a few seconds until they send a packet. The bridge forwards the
spanning tree messages of switches, so switches at both ends can detect the loop.

Packets from one tunnel (`l2tpN` or `vxlanN`) are not forwarded to another tunnel, because this
would create loops in a full mesh. In a star topology, where each site only has a tunnel to the
center, set `between-tunnels` on the central router only.

| Statement | Default | Effect |
|---|---|---|
| `mac-limit` | 8192 | Number of addresses that the bridge learns. Packets to further ones are flooded to all members |
| `member eth2 { mac-limit 10; }` | none | Number of hosts behind this member. Packets from further ones are dropped until a known one has been silent for 5 minutes |
| `flood-rate` | 1000 | Broadcast and multicast packets per second that each member may send. Increase it for multicast video |
| `between-tunnels` | off | Forward packets between tunnels |

### Bridges in virtual machines

Hypervisors often drop packets from unknown MAC addresses, and only deliver packets for the address
of the virtual card. Allow both for the card that is a member of the bridge:

| Hypervisor | Setting |
|---|---|
| VMware | Enable "promiscuous mode" and "forged transmits" |
| Hyper-V | Enable "MAC address spoofing" |
| Proxmox VE | Disable the MAC filter of its firewall |

Most public clouds do not allow this.
