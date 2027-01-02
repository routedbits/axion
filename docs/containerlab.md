# containerlab

The topology file [examples/containerlab](../examples/containerlab/axion.clab.yml) creates a small
network for [containerlab](https://containerlab.dev): your router `r1` with two upstream providers,
which are also connected to each other, with IPv4 and IPv6.

* [Deploy the lab](#deploy-the-lab): requirements, start, login
* [Guided tour](#guided-tour): routes, policies, failover
* [Access from the host](#access-from-the-host): SSH and the API
* [Create your own topology](#create-your-own-topology): a minimal file
* [Restart and remove a lab](#restart-and-remove-a-lab): commands
* [Limitations](#limitations): differences from a machine

```
             r1  AS 65001   192.0.2.0/24      2001:db8:1::/48
       eth1 /  \ eth2
           /    \
   A: r2 ---------- r3 :B
   AS 65010      AS 65020
   198.51.100.0/24    203.0.113.0/24
   2001:db8:2::/48    2001:db8:3::/48
```

r1 prefers upstream A for all destinations, and only announces its own networks.

## Deploy the lab

Requirements:

* Docker and [containerlab](https://containerlab.dev/install/)
* A login to the registry, see [Get the image](containers.md#get-the-image)

```sh
sudo containerlab deploy -t examples/containerlab/axion.clab.yml
docker exec -it clab-axion-r1 axion
```

The sessions are established after a few seconds. No login is required as long as no user is
configured.

* To use another image, such as your own build, set `AXION_IMAGE`:
  `sudo AXION_IMAGE=axion:latest containerlab deploy ...`.
* If containerlab cannot download the image although you are logged in, Docker stores the password
  in a credential helper. Run `docker pull` first.
* The `.iso`, `.qcow2`, and `.img` files are for machines, and not for containerlab.

## Guided tour

**Examine the state.** Tab completes commands, `?` explains them, and most commands accept
`| display json`:

```
show bgp
show interfaces
show interfaces addresses
show route
show route advertised neighbor 10.0.12.2
show configuration policy-options
```

**Follow the path.** Traffic to upstream B passes through A, because the policy
`UPSTREAM-IN(pref=200)` prefers A:

```
traceroute 203.0.113.1 source 192.0.2.1
traceroute 2001:db8:3::1 source 2001:db8:1::1
```

**Disable upstream A temporarily.** `commit confirmed 1` reverts the change after a minute, unless
you enter `commit` again:

```
configure
set protocols bgp group upstream-a neighbor 10.0.12.2 disable
set protocols bgp group upstream-a neighbor 2001:db8:12::2 disable
show | compare
commit confirmed 1 comment "maintenance of upstream A"
exit
traceroute 203.0.113.1 source 192.0.2.1
```

The path is now direct. After a minute, `show bgp` lists both upstreams as established again.

**Monitor the router.** Exit each command with `q`:

```
monitor
monitor bgp
monitor interfaces
```

**Examine the firewall.** Only the configured neighbors can reach BGP. This requires no rule:

```
show firewall
show firewall rules
show log last 50
```

## Access from the host

`eth0` is the management interface of containerlab. Do not configure it. The links of the topology
start at `eth1`.

SSH and the API are disabled by default. Enable them, and add a user:

```
configure
set system login user demo class super-user
set system login user demo authentication plain-text-password "a long password"
set system login user demo authentication ssh-key "ssh-ed25519 AAAA... you@laptop"
set system services ssh enable
set system services api enable
commit
```

* Connect from the host with `ssh demo@clab-axion-r1`, using the SSH key. OpenSSH before version
  9.9 also requires `set system services ssh allow-classical-key-exchange`.
* The [API](api.md) is available at `https://clab-axion-r1:8443`.
* `docker exec -it clab-axion-r1 axion` now also requires the login.

## Create your own topology

axion uses the node kind `linux`. `r1.conf` is a configuration in the format of
`show configuration`:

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

* Name the interfaces `eth1`, `eth2`, and so on.
* Without the volume, a lab starts with `r1.conf` again after it is destroyed and deployed. With
  the volume, commits are kept, and `r1.conf` is no longer read. To start over, use
  `docker volume rm lab-r1`.
* containerlab runs its nodes as privileged containers, so no additional permissions are required.

## Restart and remove a lab

| Task | Command |
|---|---|
| Restart a router | `sudo containerlab restart -t FILE --node r1`. Sessions can take a minute to return |
| Use another image | Change `image`, then run `destroy` and `deploy` |
| Remove the lab | `sudo containerlab destroy --cleanup -t FILE`. Named volumes are kept |

Do not use `docker restart`, or `request system reboot` on the router. The container then only has
the interface `eth0`. To correct this, destroy and deploy the lab again.

## Limitations

| Topic | Difference from a machine that boots axion |
|---|---|
| Image slots, upgrade, installation | Not available. `show system software` is empty |
| Kernel | Version and settings of the host. WireGuard and routing instances require the modules `wireguard` and `vrf`: `sudo modprobe -a wireguard vrf`. For other functions, see [Kernel modules](containers.md#kernel-modules) |
| Clock | Clock of the host |
| Memory | `show system memory` shows the memory of the host. Memory protection is not active |
| Interfaces | Virtual, without speed, duplex, or pluggable modules. A link has an MTU of 1500 unless you configure a different one on both ends |
| `eth0` | Default route and name servers from Docker, see [Interfaces and addresses](containers.md#interfaces-and-addresses) |
| Performance | Not comparable with a machine |

Tested with containerlab 0.84. Running the disk image as a virtual machine in containerlab has not
been tested.
