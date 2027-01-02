# Interfaces

Names and settings of cards and VLANs. Other pages are about [addresses](addresses.md),
[bundles and bridges](bridges.md) and [tunnels](tunnels.md).
All statements are in the reference, under [interfaces](reference/configuration.md#interfaces)
and [protocols](reference/configuration.md#protocols).

* [VLANs](#vlans): units of a card
* [Shaping](#shaping): send less than a card can
* [What the network card does](#what-the-network-card-does): offloading
* [LLDP](#lldp): which port a cable leads to
* [State](#state): counters, modules, errors

| Name | Kind |
|---|---|
| `eth0`, `eth1`, ... | Network cards |
| `eth0.100`, ... | Units of a card, for [VLANs](#vlans) |
| `bond0`, ... | Several cards as one, see [Bundles](bridges.md#bundles). They have units, too |
| `bridge1`, ... | Interfaces that are connected on layer 2, see [Bridges](bridges.md#bridges). They have units, too. Up to 4 digits |
| `dum0`, ... | Dummy interfaces, for addresses that are always up (loopbacks). Up to 12 digits |
| `wg0`, ... | [WireGuard tunnels](tunnels.md#wireguard). Up to 13 digits, such as the AS number of the peer: `wg4242420207` |
| `l2tp1`, ... | [L2TPv3 sessions](tunnels.md#l2tpv3), with units like a card. Up to 4 digits. There is no `l2tp0` |
| `vxlan1`, ... | [VXLAN](tunnels.md#vxlan), with units like a card. Up to 4 digits. There is no `vxlan0` |
| `gre1`, ... | [GRE tunnels](tunnels.md#gre-and-ipip). Up to 12 digits. There is no `gre0` |
| `ipip1`, ... | [IPIP tunnels](tunnels.md#gre-and-ipip). Up to 11 digits. There is no `ipip0` |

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
clear neighbors 192.0.2.10       forget a host, for example after it was replaced
clear neighbors interface eth1   forget all hosts on an interface
show mac-addresses [bridge1]     Hosts behind members of bridges and ends of VXLAN
show lldp neighbors              the other ends of cables
monitor interfaces [eth0]        live bandwidth
```

Modules need real hardware whose driver can read them. `show interfaces ... pluggables`
reads them when you ask, at most once a second, so that you see what a change to a link
does. As that is slow on some cards, they are also read once a minute, and when the link
changes. The greeting after the login, `monitor` and the metrics show that last reading.
Empty cages are tried every ten minutes, when the link changes, when you show them, and
once a minute while `monitor` or the greeting look.

Metrics have the same:
`axion_pluggable_rx_power_dbm`, `tx_power_dbm` and `bias_milliamperes` for each lane,
`temperature_celsius`, `voltage_volts`, and the limits of the vendor in
`axion_pluggable_limit`.
