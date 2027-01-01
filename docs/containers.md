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

While the repository is private, the registry asks for a login. Create a
[personal access token (classic)](https://github.com/settings/tokens) with the scope
`read:packages` and enter it as the password:

```sh
docker login ghcr.io -u <your GitHub name>
```

The images in the registry are not signed. Files of a release have checksums next to them.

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

## containerlab

[examples/containerlab](../examples/containerlab/axion.clab.yml) is a small
internet: your router with two upstreams that also know each other, with IPv4 and
IPv6.

```
             r1  AS 65001   192.0.2.0/24      2001:db8:1::/48
       eth1 /  \ eth2
           /    \
   A: r2 ---------- r3 :B
   AS 65010      AS 65020
   198.51.100.0/24    203.0.113.0/24
   2001:db8:2::/48    2001:db8:3::/48
```

r1 prefers upstream A for everything, and announces nothing but its own networks.

You need Docker and [containerlab](https://containerlab.dev/install/), and a login to the
registry, see [above](#get-the-image). To use another image, such as your own build, set
`AXION_IMAGE`: `sudo AXION_IMAGE=axion:latest containerlab deploy ...`. If containerlab may not
load the image although you are logged in, your Docker keeps the password in a credential
helper: run `docker pull` first. The `.iso`, `.qcow2` and `.img` files are for machines, not for
containerlab.

```sh
sudo containerlab deploy -t examples/containerlab/axion.clab.yml
docker exec -it clab-axion-r1 axion
```

The sessions are up after a few seconds. No login is needed as long as no user is
configured.

### A tour

**What is there.** Tab completes, `?` explains, and most commands take
`| display json`.

```
show bgp
show interfaces
show interfaces addresses
show route
show route advertised neighbor 10.0.12.2
show configuration policy-options
```

**Follow the traffic.** To upstream B it goes through A, because the policy
`UPSTREAM-IN(pref=200)` prefers A:

```
traceroute 203.0.113.1 source 192.0.2.1
traceroute 2001:db8:3::1 source 2001:db8:1::1
```

**Take upstream A down, with a safety net.** `commit confirmed 1` undoes itself after
a minute, unless you type `commit` again:

```
configure
set protocols bgp group upstream-a neighbor 10.0.12.2 disable
set protocols bgp group upstream-a neighbor 2001:db8:12::2 disable
show | compare
commit confirmed 1 comment "maintenance of upstream A"
exit
traceroute 203.0.113.1 source 192.0.2.1
```

Now the path is direct. Wait for a minute, and `show bgp` has both upstreams again.

**Watch it live.** Leave each with `q`:

```
monitor
monitor bgp
monitor interfaces
```

**What protects it.** The firewall lets only the configured neighbors reach BGP,
without a rule of yours:

```
show firewall
show firewall rules
show log last 50
```

### From the host

`eth0` is the management interface of containerlab; leave it out of the
configuration. Links start at `eth1`. SSH and the API are off until you enable them
and add a user:

```
configure
set system login user demo class super-user
set system login user demo authentication plain-text-password "a long password"
set system login user demo authentication ssh-key "ssh-ed25519 AAAA... you@laptop"
set system services ssh enable
set system services api enable
commit
```

Then `ssh demo@clab-axion-r1` works from the host, with the key. With an OpenSSH older
than 9.9, also `set system services ssh allow-classical-key-exchange`. The API is at
`https://clab-axion-r1:8443`, see [API](api.md).
From then on, `docker exec -it clab-axion-r1 axion` asks for the login too.

### Your own topology

axion is a node of the kind `linux`. This is all it takes; `r1.conf` is a configuration
as `show configuration` prints it:

```yaml
name: lab
topology:
  nodes:
    r1:
      kind: linux
      image: ghcr.io/routedbits/axion:latest
      binds:
        - r1.conf:/config/startup.conf:ro   # read at the first start only
      volumes:
        - lab-r1:/config                    # optional: keeps what you commit
    r2:
      kind: linux
      image: ghcr.io/routedbits/axion:latest
  links:
    - endpoints: ["r1:eth1", "r2:eth1"]
```

* Name the interfaces `eth1`, `eth2` and so on.
* Without the volume, a lab that is destroyed and deployed starts with `r1.conf` again.
  With it, commits stay, and `r1.conf` is no longer read. `docker volume rm lab-r1` starts
  over.
* containerlab runs its nodes privileged, so no further rights are needed.

### Restart, change and remove it

| | |
|---|---|
| Restart a router | `sudo containerlab restart -t FILE --node r1`. Sessions can take a minute to return |
| Use another image | Change `image`, then `destroy` and `deploy` |
| Remove the lab | `sudo containerlab destroy --cleanup -t FILE`. Named volumes stay |

Do not use `docker restart` or, on the router, `request system reboot`: the container then
comes back with `eth0` only. If that happened, destroy and deploy the lab.

### Limits

What differs from a machine that boots axion:

| | |
|---|---|
| Image slots, upgrade, installation | None. `show system software` is empty |
| Kernel | That of the host, with its version and settings. WireGuard and routing instances need its modules `wireguard` and `vrf`: `sudo modprobe -a wireguard vrf` |
| Clock | That of the host |
| Memory | `show system memory` shows the host. Memory protection is off |
| Interfaces | Virtual: no speed, duplex or pluggables. A link has the MTU 1500 unless you configure another; do so at both ends |
| `eth0` | Has a default route and name servers from Docker, see above |
| Speed | Tells nothing about that of a machine |

These were tested with containerlab 0.84. Running the disk image in containerlab, as a
virtual machine, has not been tested.
