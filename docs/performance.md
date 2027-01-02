# Performance

Forwarding rates of axion on real hardware, and how to measure your own.

* [Summary](#summary): one line for each device
* [Protectli VP4650](#protectli-vp4650): rates, features, bursts
* [Virtual machine](#virtual-machine): virtio
* [Method](#method): what the numbers mean
* [Measure your own hardware](#measure-your-own-hardware): with a second machine

## Summary

Maximum forwarding rates with many flows:

| Device | Network card | 64 bytes, IPv4 | 64 bytes, IPv6 | 1518 bytes |
|---|---|---|---|---|
| [Protectli VP4650](#protectli-vp4650) | Intel I225-V | 1.7 Mpps | 1.3 to 1.5 Mpps | Line rate |

Mpps are million packets per second. The project measured these values with VLANs, and with the
generator on the same device. With small packets, a router is limited by the number of packets, not
by the speed of the port. All values were measured with few routes, not with a full routing table.

## Protectli VP4650

| | |
|---|---|
| Processor | Intel Core i5-10210U, 1.6 GHz base clock, 4 cores, 8 threads |
| Memory | 16 GB |
| Network cards | 6 x Intel I225-V, 2.5 Gbit/s, driver `igc`, 4 queues, PCIe 5 GT/s x1 |
| Firmware | 5.17 from November 2022, frequency governor `powersave` of `intel_pstate` |
| Software | Development version before 0.1.0, kernel 7.3.11 |
| Generator | On the same device, on another port |

### Forwarding

| Traffic | IPv4 | IPv6 |
|---|---|---|
| 64 bytes, one flow | 0.73 Mpps | 0.57 Mpps |
| 64 bytes, one flow, VLANs | 0.6 Mpps | 0.53 Mpps |
| 64 bytes, many flows | At least 1.4 Mpps | 0.98 Mpps |
| 64 bytes, many flows, VLANs | 1.7 Mpps | 1.3 to 1.5 Mpps |
| 1518 bytes, VLANs | 0.2 Mpps, line rate | 0.2 Mpps, line rate |
| TCP, VLANs | 2.33 Gbit/s, line rate | 2.3 Gbit/s, line rate |

* **Many flows without VLANs** were measured with only one generator thread, and with VLANs with
  two. With IPv4, no packets were lost, so the generator was the limit. With IPv6, packets were
  lost. Why this result is lower than with VLANs is not known.
* **One flow** uses one queue of the card, and therefore one processor. This also applies to all UDP
  packets between two addresses, such as a tunnel between two routers, because this card selects
  the queue by the addresses only.
* **At line rate with 1518 bytes,** one flow uses 29 % of one processor. Many flows use 9 to 13 % of
  each of four.
* **300,000 packets per second** of 64 bytes, many flows, use 14 to 23 % of each of four
  processors.

### Features

IPv4, 64 bytes, 1000 flows, VLANs:

| Feature | Maximum rate |
|---|---|
| None | 1.7 Mpps |
| Firewall filter, 5 terms that do not match | 1.5 Mpps |
| Stateful filter, or source NAT | 1.7 Mpps |
| Policing | 1.55 Mpps |
| Shaping | About 1 Mpps, and as low as 0.3 Mpps in one of three runs |

The flows were open during the measurement. New connections require more work.

### Bursts

If packets arrive faster than they are processed, they wait in the ring of the card. If the ring is
full, packets are lost, even if the average rate is low. Loss in bursts of one flow, for different
values of [`ring-size`](interfaces.md#hardware-offload):

| Burst | 256 | 512 | 1024 | 2048 | 4096 |
|---|---|---|---|---|---|
| 512 packets, 64 bytes | 34 % | 0 | 0 | 0 | 0 |
| 1024 packets, 64 bytes | 59 % | 35 % | 0 | 0 | 0 |
| 2048 packets, 64 bytes | 78 % | 64 % | 39 % | 0 | 0 |
| 1024 packets, 580 bytes | 45 % | 18 % | 0 | 0 | 0 |
| 4000 packets, 580 bytes | 57 % | 52 % | 38 % | 14 % | 0 |
| 4000 packets, 1518 bytes | 9 % | 6 % | 0 | 0 | 0 |

The bursts are as fast as the generator sends, which is line rate for 580 and 1518 bytes. The
processors were idle before each burst, and forward fewer packets at first than under constant
load. So bursts can lose packets at a rate that is below the maximum.

Values below 1 % are shown as 0. The ring size did not change the maximum rate. The driver uses 256
by default. axion uses 1024 on devices with at least 4 GB of memory.

## Virtual machine

A VM with 2 processors, 4 GB of memory, and a virtio card with one queue received 190,000 packets
per second of 64 bytes, addressed to the router itself. This used 26 to 35 % of one processor.
The other one remained idle, because one queue uses one processor. Forwarding was not measured.

## Method

* **Maximum rate:** the forwarded packets while more arrive than the router can process, except at
  line rate. The highest rate without loss is lower, and was not measured.
* Each value is the median of two or three runs of 3 to 5 seconds. Bursts ran three times for 2
  seconds. TCP ran for 5 or 10 seconds with
  [`request speed-test`](speed-test.md), with IPv6 only once. Rates and losses of UDP are from the
  counters of the network cards.
* **Many flows** are UDP packets with random addresses and ports. **One flow** always has the same.
* **Packet sizes** are those of Ethernet frames with checksum, and without the VLAN tag.
* **VLANs:** packets arrive in one VLAN and leave in another one, on the same port.
* The routes were in a routing instance with fewer than 20 routes. Ethernet flow control was
  disabled, because it makes the sender pause instead of losing packets.

With the **generator on the same device**, the generator uses one or two of the 8 threads, and
shares cores with the threads that forward packets. If one flow and the generator shared a core,
the rate was up to 40 % lower. Such values are not in the tables for one flow. With many flows,
this cannot be avoided, so a device that only forwards can be faster.

## Measure your own hardware

Connect two ports of the router to two ports of a second Linux machine. Packets go from `eth1` of
the generator through the router to its `eth2`:

```axion
interfaces {
    eth1 {
        family inet {
            address 198.18.0.1/24;
        }
    }
    eth2 {
        family inet {
            address 198.18.1.1/24;
        }
    }
}
routing-options {
    static 198.19.0.0/16 {
        next-hop 198.18.1.2;
    }
}
```

Save this script as `generate.sh` on the generator. It sends IPv4 only:

```sh
#!/bin/sh
# Sends UDP packets: generate.sh <MAC address> <size> <seconds> <one|many> [<threads>]
# The MAC address is that of eth1 of the router. Flows are one or many.
threads=${5:-1}
ip address replace 198.18.1.2/24 dev eth2
ip link set eth1 up
ip link set eth2 up
# The generator must not send the packets that it receives back to the router.
sysctl -qw net.ipv4.ip_forward=0
# With flow control, the router slows down the generator instead of losing packets.
ethtool -A eth1 autoneg off rx off tx off
sleep 3 # some cards restart the link
until grep -q 1 /sys/class/net/eth1/carrier && grep -q 1 /sys/class/net/eth2/carrier; do
	sleep 1
done

modprobe pktgen
cd /proc/net/pktgen || exit 1
trap 'echo stop >pgctrl' EXIT
trap 'exit 1' INT TERM
source=198.18.0.10 destination=198.19.0.1 source_port=1000 destination_port=2000
if [ "$4" = many ]; then
	source=198.18.0.250 destination=198.19.255.250 source_port=60000 destination_port=60000
fi
echo reset >pgctrl
thread=0
while [ "$thread" -lt "$threads" ]; do
	card=eth1@$thread
	echo "add_device $card" >"kpktgend_$thread"
	for setting in "count 0" "delay 0" "pkt_size $(($2 - 4))" "dst_mac $1" \
		"src_min 198.18.0.10" "src_max $source" "dst_min 198.19.0.1" "dst_max $destination" \
		"udp_src_min 1000" "udp_src_max $source_port" "udp_dst_min 2000" "udp_dst_max $destination_port" \
		"flag IPSRC_RND" "flag IPDST_RND" "flag UDPSRC_RND" "flag UDPDST_RND" \
		"flag QUEUE_MAP_CPU"; do
		echo "$setting" >"$card"
	done
	thread=$((thread + 1))
done
echo start >pgctrl &
sleep "$3"
echo stop >pgctrl
wait
awk -v s="$3" '/pkts-sofar/ { n += $2 } END { printf "%d packets sent, %d per second\n", n, n / s }' eth1@*
```

The script turns off forwarding on the generator, which cuts off containers and virtual machines
there. If it was on before, turn it on again afterwards with `sysctl -w net.ipv4.ip_forward=1`.

1. Run `sh generate.sh 00:00:5e:00:53:01 64 10 many 2` as root at least three times, with the MAC
   address of `eth1` of the router. Then repeat with `one` instead of `many`.
2. Meanwhile, run `show system cpu` on the router.
3. Compare the output packets in `show interfaces eth2` before and after the run with the packets
   that the script reports. Wait a few seconds before the second reading, because some cards update
   their counters with a delay. The difference is the loss, and the output packets divided by the
   seconds are the rate. `overrun` in `show interfaces eth1` counts the packets that were lost
   because the card or a queue was full.
4. If no packets are lost, the generator or the connection is the limit, not the router. Try more
   threads, up to the number of processors of the generator.
5. Repeat with a size of 1518.
6. Measure TCP with iperf3 between two systems behind the router, not with the router itself.

Send your results with the [form for
issues](https://github.com/routedbits/axion/issues/new?template=performance.yml), so that others can
compare hardware. They are published on this page, marked as sent in by a user.
