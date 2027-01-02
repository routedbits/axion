# Containers

The same router, without images and slots, for labs and tests. The registry asks for a login
first, see [Get the image](#get-the-image).

```sh
docker run -d --name r1 --cap-add NET_ADMIN --cap-add NET_BROADCAST \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  -v r1-config:/config ghcr.io/routedbits/axion:latest
docker exec -it r1 axion
```

## Get the image

| From | |
|---|---|
| The registry | `ghcr.io/routedbits/axion:latest` is the newest release, without pre-releases. Docker keeps the one it has until you run `docker pull`. To stay with a version, name it: `ghcr.io/routedbits/axion:1.2.3` |
| The file of a release | `docker load < axion-1.2.3-container.tar.gz` for machines that cannot reach the registry. The image is then called `axion:1.2.3` |
| The source | `make container` builds `axion:latest` |

Files of a release have checksums next to them. For these and for the images in the registry, you
can [check where they were built](upgrade.md#check-where-a-file-was-built).

## Good to know

* The configuration is kept in `/config`. If there is none,
  `/config/startup.conf` is loaded at the first start.
* Interfaces that are not configured are left alone, as they belong to Docker.
  That is why a container without any configuration has an address and reaches the
  internet: Docker gives it a default route and name servers.
  * The route is the last resort, behind every default route of the router.
    `show route` lists it as `container` while it is in use. It is never announced.
  * The name servers are used until you configure `system name-server`. Names without a
    dot are completed as Docker says (`--dns-search`), not with `system domain-name`.
  * Configure the interface to take over its addresses. Docker's route goes away
    with them.

  A machine that boots axion has none of this until you configure it.
* The prompt, the API and exported logs use the configured `system host-name`.
  Without one, the prompt shows the name that Docker gave the container.
* With more than one network, Docker may swap the interfaces when it restarts a
  container. Give them names (Docker 28 or later):
  `docker network connect --driver-opt com.docker.network.endpoint.ifname=eth1 NETWORK r1`.
* The log also goes to `docker logs`.
* WireGuard and routing instances need the modules `wireguard` and `vrf` of the
  host.
* GRE and IPIP tunnels need `ip_gre` and `sit`, over IPv6 `ip6_gre` and `ip6_tunnel`.
* L2TPv3 needs `l2tp_eth`, and without UDP also `l2tp_ip` or `l2tp_ip6`.
* VXLAN needs `vxlan`, and bridges need `bridge` and `nft_meta_bridge`.
* If the host has loaded the module `br_netfilter`, as Docker may do, the firewall also sees
  packets between the members of a bridge.
* `mac-limit` of a bridge needs Linux 6.7 or later on the host. Older ones ignore it. Those of
  members always work.
* A WireGuard tunnel with a `routing-instance` also needs
  `--sysctl net.ipv4.udp_l3mdev_accept=1`. Leave it out otherwise: tunnels without a
  `listen-port` then accept packets from all instances.
* The files in `/config` belong to the user `axion` of the container, except
  `startup.conf`. Only a small process in it runs as root, see
  [Architecture](architecture.md#who-runs-as-root).
* Upgrades are done with a new container image.
