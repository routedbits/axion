# Containers

The container image contains the same router without the kernel, the boot loader, and the image
slots. It is intended for labs and tests. For a lab with several routers, see [Try axion in a
lab](containerlab.md).

* [Run a container](#run-a-container): start and log in
* [Get the image](#get-the-image): registry, file, source
* [Interfaces and addresses](#interfaces-and-addresses): what Docker provides
* [Kernel modules](#kernel-modules): requirements on the host
* [Limitations and notes](#limitations-and-notes): files, logs, upgrades

## Run a container

```sh
docker run -d --name r1 --cap-add NET_ADMIN --cap-add NET_BROADCAST \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  -v r1-config:/config ghcr.io/routedbits/axion:latest
docker exec -it r1 axion
```

The configuration is stored in `/config`. If there is none, the router loads `/config/startup.conf`
at the first start.

## Get the image

| Source | Command or name |
|---|---|
| Registry | `ghcr.io/routedbits/axion:latest` is the latest release, or the latest pre-release until the first release is available. Docker uses its local copy until you run `docker pull`. To use a fixed version, specify it: `ghcr.io/routedbits/axion:1.2.3` |
| File of a release | `docker load < axion-1.2.3-container.tar.gz`, for machines without access to the registry. The image is then named `axion:1.2.3` |
| Source code | `make container` builds `axion:latest` |

The files of a release are published with checksums. For these files and for the images in the
registry, you can [verify the build provenance](upgrade.md#verify-the-build-provenance).

## Interfaces and addresses

Interfaces that are not configured remain under the control of Docker. A container without a
configuration therefore has an address, a default route, and name servers from Docker:

* The default route of Docker has the lowest priority, after every default route of the router.
  `show route` lists it as `container` while it is in use. It is never advertised.
* The name servers of Docker are used until you configure `system name-server`. Names without a dot
  are completed as configured in Docker (`--dns-search`), and not with `system domain-name`.
* To replace the addresses of an interface, configure it. The default route of Docker is then
  removed with the addresses.

With several networks, Docker can swap the interfaces when it restarts a container. Assign fixed
names (Docker 28 or later):

```sh
docker network connect --driver-opt com.docker.network.endpoint.ifname=eth1 NETWORK r1
```

## Kernel modules

The router uses the kernel of the host. These functions require modules there:

| Function | Modules |
|---|---|
| Routing instances | `vrf` |
| WireGuard | `wireguard` |
| GRE and IPIP | `ip_gre` and `sit`; over IPv6 `ip6_gre` and `ip6_tunnel` |
| L2TPv3 | `l2tp_eth`; without UDP also `l2tp_ip` or `l2tp_ip6` |
| VXLAN | `vxlan` |
| Bridges | `bridge` and `nft_meta_bridge` |
| [NAT64](nat.md#nat64-in-containers) | `veth`, `sch_ingress`, `cls_bpf` and `nft_connlimit`. Also requires `--cap-add BPF` and Linux 5.12 or later |

* `mac-limit` of a bridge requires Linux 6.7 or later on the host. Older kernels ignore it. The
  `mac-limit` of bridge members works on all versions.
* If the module `br_netfilter` is loaded on the host, which Docker may do, the firewall also
  filters packets between the members of a bridge.
* A WireGuard tunnel with a `routing-instance` also requires
  `--sysctl net.ipv4.udp_l3mdev_accept=1`. Do not set it otherwise, because tunnels without a
  `listen-port` then accept packets from all instances.

## Limitations and notes

* The prompt, the API, and exported logs use the configured `system host-name`. Without one, the
  prompt shows the name that Docker assigned.
* The log is also available with `docker logs`.
* Files in `/config` belong to the user `axion` of the container, except `startup.conf`. Only a
  small process in the container runs as root, see [Privilege
  separation](architecture.md#privilege-separation).
* To upgrade, use a new container image.
* [Memory protection](memory.md#memory-protection) is not active. Limits for DNS servers are
  described in [Security and limits](dns.md#security-and-limits).
