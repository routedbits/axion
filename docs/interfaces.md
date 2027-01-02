# Interfaces

Names, physical settings, VLANs, and the state of interfaces. Related pages: [IP
addressing](addresses.md), [Link aggregation and bridging](bridges.md), and [Tunnels](tunnels.md).
All statements are in the [reference](reference/configuration.md#interfaces).

* [Interface names](#interface-names): types, and how ports are numbered
* [Basic configuration](#basic-configuration): addresses, MTU, MAC address, speed
* [VLANs](#vlans): 802.1Q and QinQ
* [Hardware offload](#hardware-offload): checksums, segmentation, queues
* [LLDP](#lldp): discover the devices at the other end of cables
* [Verification](#verification): state, counters, pluggable modules

## Interface names

| Name | Type |
|---|---|
| `eth0`, `eth1`, ... | Ethernet ports |
| `eth0.100`, ... | Units of a port, for [VLANs](#vlans) |
| `bond0`, ... | [Aggregated ports](bridges.md#link-aggregation). Support units |
| `bridge1`, ... | [Bridges](bridges.md#bridging). Support units. Up to 4 digits |
| `dum0`, ... | Dummy interfaces for addresses that are always up (loopbacks). Up to 12 digits |
| `wg0`, ... | [WireGuard tunnels](tunnels.md#wireguard). Up to 13 digits, which leaves room for the AS number of the peer |
| `gre1`, ... | [GRE tunnels](tunnels.md#gre-and-ipip). Up to 12 digits. `gre0` does not exist |
| `ipip1`, ... | [IPIP tunnels](tunnels.md#gre-and-ipip). Up to 11 digits. `ipip0` does not exist |
| `l2tp1`, ... | [L2TPv3 sessions](tunnels.md#l2tpv3). Support units. Up to 4 digits. `l2tp0` does not exist |
| `vxlan1`, ... | [VXLAN](tunnels.md#vxlan). Supports units. Up to 4 digits. `vxlan0` does not exist |

The name of an Ethernet port belongs to its PCI slot. At the first start, the router numbers the
ports in the order of their slots. After that, a slot keeps its name across reboots, upgrades, and
the replacement of a card. A new card gets the lowest free number and never renames others.
`show interfaces eth0` prints the slot.

## Basic configuration

An interface is down until it is configured. A configured interface is up unless it contains
`disable`.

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

* `mac-address` replaces the hardware address. Many providers drop packets from addresses that they
  did not assign.
* `speed` disables autonegotiation. Virtual network cards ignore or refuse it.
* `shaping-rate` limits the transmit rate, see [Traffic shaping](qos.md#traffic-shaping).
* `dum0` is the usual place for the router ID and for the source address of BGP sessions.

## VLANs

A `unit` is a subinterface that receives packets with a VLAN tag. `vlan-id` sets one tag, and
`vlan-tags` sets two (QinQ):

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

* `unit 200` of `eth1` is the interface `eth1.200` in filters, NAT, BGP, routing instances, and
  commands.
* The unit number can be any number from 0 to 9999. It is customary to use the VLAN ID. If a
  customer moves to another VLAN, the unit and all references to it can stay the same.
* `outer` accepts a TPID before the VLAN ID. The default is `0x8100` (802.1Q). Many carriers
  require `0x88a8` (802.1ad). For a single tag with this TPID, omit `inner`.
* A VLAN ID whose units use inner tags cannot also have a unit without an inner tag.
* Each unit has its own addresses, DHCP client, shaping, and description, and can be in another
  [routing instance](vrf.md) than the port. It shares `mac-address`, `speed`, and `duplex` with the
  port. If the port is disabled, its units are down.
* Untagged packets belong to the port itself. Configure their addresses directly under the port.
  They do not belong to `unit 0`.
* The MTU of a unit defaults to the MTU of the port, and cannot be larger. It does not include the
  tags, which add 4 bytes each. If large packets with two tags are lost, a switch or hypervisor on
  the path does not support the larger frames. Set `mtu 1496` on the unit.
* A change of the tags interrupts traffic on the unit.
* The virtual networks of most hosting providers drop tagged packets. Use VLANs on physical
  servers, and on hypervisors that you control.

## Hardware offload

Network cards verify and calculate checksums, segment and merge packets, and distribute received
packets over several queues, which different processors serve. All packets of one connection use
the same queue. Drivers enable what they support, so normally no configuration is required. Show
the state with `show interfaces eth0 offload`:

```
admin@edge1> show interfaces eth0 offload
eth0
  Checksums:         received on, sent on
  Split on sending:  TCP on, other on
  Join received:     GRO off, LRO not possible
  VLAN tags:         received on, sent on
  Queues:            1 of 4
```

To work around a defect in a driver or hypervisor, or to tune the card:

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

| Statement | Effect |
|---|---|
| `no-receive-checksum` | Verify the checksums of received packets with the processor. Virtual cards often cannot disable this offload |
| `no-transmit-checksum` | Calculate the checksums of sent packets with the processor. This also disables segmentation by the card |
| `no-receive-merge` | Do not merge received packets of a connection (GRO, LRO) |
| `no-transmit-segmentation` | Do not segment large packets on the card (TSO, GSO) |
| `queues` | Number of queues. More queues than processors have no benefit |
| `ring-size` | Packets that each queue can hold. Larger rings absorb bursts, but use memory. Some drivers round the value, others only accept powers of two. The default is that of the driver. For cards with the driver `igc`, it is 1024 for received packets if the router has at least 4 GB of memory. This uses up to 16 MB for each port in use, instead of 4 MB |

* If the card does not support a setting, the commit fails. If this happens at startup, for example
  with a replacement card, the interface works without the setting.
* Removing a statement restores the previous setting of the card.
* On many cards, a change of `queues` or `ring-size` interrupts the link briefly. Other commits do
  not affect them.

## LLDP

LLDP identifies the device and port at the other end of a cable, if both sides use it:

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
Interface  System   Port                      Description   Valid for
eth0       switch1  TenGigabitEthernet1/0/24  edge1 uplink      1m40s
```

`show lldp neighbors detail` adds the description and addresses of the system.

**LLDP is disabled by default**, because it discloses information about the router. Keep it
disabled on ports toward exchanges, providers, and customers, or use `receive-only`, which sends
nothing.

* The router sends the port name, a hardware address that is the same on all ports, and the host
  name. `send` replaces the host name with `port-description`, `software-version`, several of
  these, or `none`. `management-address` adds addresses for the management of this router.
* `interface all` applies to all Ethernet ports, including ports that are added later. Settings of
  a specific interface, such as `disable`, take precedence.
* LLDP runs on physical ports only: on each member of an aggregated interface, but not on VLANs,
  tunnels, or per routing instance.
* Received information is not verified, and expires after an hour at most. The router stores up to
  8 neighbors per interface. The metric `axion_lldp_neighbors` counts them.
* Some network cards, such as Intel cards with the drivers `i40e` and `ice`, process LLDP in their
  firmware. Neither side then sees this router until the function is disabled in the card.
* Hypervisors and bridges do not forward LLDP. A virtual machine only sees the switch through a
  card of its own (PCI passthrough).

## Verification

```
admin@edge1> show interfaces
Interface  State  Description         For      Input   Output  Errors  Drops  Speed   MTU
eth0       up     Provider A          -    1.48 kbps  457 bps       0      0      -  1500
eth1       up     Provider B          -    1.47 kbps  457 bps       0      0      -  1500
eth2       up     Customer, AS 64511  -    1.61 kbps  519 bps       0      0      -  1500
dum0       up     Loopback            -        0 bps    0 bps       0      0      -  1500
```

| Command | Output |
|---|---|
| `show interfaces` | State, description, rates, errors, and drops of all interfaces |
| `show interfaces eth0` | Error types, drops, driver, slot, and speed |
| `show interfaces addresses` | One line for each address |
| `show interfaces eth0 offload` | Hardware offload, queues, and their processors |
| `show interfaces pluggables` | One line for each pluggable module, with its worst state |
| `show interfaces eth0 pluggables` | Type, light levels, and temperature of one module |
| `show lldp neighbors` | Devices at the other end of cables |
| `show neighbors` | ARP and neighbor discovery tables |
| `clear neighbors 192.0.2.10` | Delete an entry, for example after a host was replaced |
| `clear neighbors interface eth1` | Delete all entries of an interface |
| `show mac-addresses [bridge1]` | MAC addresses learned by bridges and VXLAN |
| `monitor interfaces [eth0]` | Live bandwidth |

### Lost packets

`show interfaces eth0` shows why packets were lost:

* **Drops** in the input direction are mostly packets that the router does not process, such as
  the spanning tree frames that many switches send every 2 seconds. Some drivers also count
  packets here that the card has lost.
* **`overrun`** counts packets that were lost because the card or one of its queues was full. The
  metric is `axion_interface_overruns_total`. `show interfaces eth0 offload` shows the losses of
  each queue. Most hypervisors do not report the packets that they drop before a virtual card.

### Pluggable modules

The diagnostic values of SFP and similar modules require physical hardware with driver support. The
router reads modules once a minute and when the link changes, because reading is slow on some
cards. All displays show the last reading and its age. Empty module slots are checked every ten minutes,
when the link changes, and once a minute while a user displays them.

The metrics `axion_pluggable_rx_power_dbm`, `axion_pluggable_tx_power_dbm`, and
`axion_pluggable_bias_milliamperes` contain the values of each lane.
`axion_pluggable_temperature_celsius`, `axion_pluggable_voltage_volts`, and the vendor limits in
`axion_pluggable_limit` describe the module.
