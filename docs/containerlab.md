# Try axion in a lab

Run a network of three routers on one Linux machine with [containerlab](https://containerlab.dev),
without a virtual machine or hardware. The sessions are established a few seconds after the start.

* [Deploy the lab](#deploy-the-lab): from nothing to established BGP sessions
* [Guided tour](#guided-tour): path selection, rollback, link failure, maintenance without packet loss
* [Lab with FRR](#lab-with-frr): axion and another routing daemon, rejected routes
* [Access from the host](#access-from-the-host): SSH and the API
* [Create your own topology](#create-your-own-topology): a minimal file
* [Restart and remove a lab](#restart-and-remove-a-lab): commands
* [Troubleshooting](#troubleshooting): images, permissions, modules, macOS, and Windows
* [Limitations](#limitations): differences from a machine

```
             r1  AS 64496   192.0.2.0/24      2001:db8:1::/48
       eth1 /  \ eth2
           /    \
   A: r2 ---------- r3 :B
   AS 64500      AS 64510
   198.51.100.0/24    203.0.113.0/24
   2001:db8:2::/48    2001:db8:3::/48
```

`r1` is your router. It has two upstream providers, which are also connected to each other. It
prefers upstream A for all destinations, and only advertises its own networks.

## Deploy the lab

Requirements:

* Linux on a 64-bit x86 processor. For other systems, see [macOS and
  Windows](#macos-and-windows).
* Docker and [containerlab](https://containerlab.dev/install/).
* About 30 MB of memory for each router. An idle router uses less than 1 % of a processor.

1. Download the files of the [examples](../examples/containerlab) into the directory
   `containerlab`:

```sh
curl -fsSL https://github.com/routedbits/axion/archive/refs/heads/main.tar.gz |
  tar -xz --strip-components=2 axion-main/examples/containerlab
cd containerlab
```

2. Start the lab. The first start downloads the image, which has about 20 MB:

```sh
sudo containerlab deploy -t axion.clab.yml
```

3. Log in to `r1`. No password is required as long as no user is configured:

```sh
docker exec -it clab-axion-r1 axion
```

All sessions are established after about 5 seconds:

```
root@r1> show bgp
Neighbor           AS  State        For  IPv4  IPv6  Description
198.51.100.5    64500  Established  5s      2     -  Upstream A
203.0.113.5     64510  Established  5s      2     -  Upstream B
2001:db8:12::2  64500  Established  5s      -     2  Upstream A
2001:db8:13::2  64510  Established  5s      -     2  Upstream B
```

`docker exec -it clab-axion-r2 axion` logs in to the other routers in the same way. Press Tab to
complete a command, and `?` for help. `help` displays this manual.

## Guided tour

The tour takes about 10 minutes. Steps 3 and 4 need two more terminals.

### 1. Find the best path

`r1` has two paths to the network of upstream B. `Inactive reason` shows why one of them is not
used:

```
root@r1> show route 203.0.113.1 detail
203.0.113.0/24, BGP
  State:             active
  Age:               6s
  Type:              unicast
  Next hop:          198.51.100.5 on eth1
  Preference:        100
  BGP next hop:      198.51.100.5
  AS path:           64500 64510 (length 2)
  Origin:            IGP
  Local preference:  200

203.0.113.0/24, BGP
  State:             not active
  Inactive reason:   lower local preference
  Age:               6s
  Type:              unicast
  Next hop:          203.0.113.5 on eth2
  Preference:        100
  BGP next hop:      203.0.113.5
  AS path:           64510 (length 1)
  Origin:            IGP
  Local preference:  100
```

The longer AS path is preferred, because the policy `UPSTREAM-IN(pref=200)` sets a higher local
preference for upstream A. Both groups use the same policy with a different
[parameter](policy.md#parameters-and-variables):

```
show configuration policy-options
show configuration protocols bgp
traceroute 203.0.113.1 source 192.0.2.1
traceroute 2001:db8:3::1 source 2001:db8:1::1
```

See [Best path selection](routes.md#best-path-selection) for all reasons.

### 2. Change a policy, with automatic rollback

Prefer upstream B on `r1`. `commit confirmed 1` restores the previous configuration after a minute,
unless you enter `commit` again:

```
configure
delete protocols bgp group upstream-b import
set protocols bgp group upstream-b import UPSTREAM-IN(pref=300)
show | compare
commit confirmed 1
run show route 203.0.113.1
exit
```

The path through B is active immediately:

```
root@r1# run show route 203.0.113.1
  Prefix          Protocol  Next hop      Interface  Age  AS path
* 203.0.113.0/24  BGP       203.0.113.5   eth2       1s   64510
  203.0.113.0/24  BGP       198.51.100.5  eth1       13s  64500 64510
```

After a minute, `show route 203.0.113.1` lists upstream A as the active path again. This also works
if a change interrupts your own access to a router, see [Commit and
rollback](configuration-management.md#commit-and-rollback).

### 3. Disconnect a link

Wait until `show route 203.0.113.1` lists upstream A as the active path again, which takes up to a
minute after step 2. Then send a packet every 0.2 seconds from `r1` to the network of upstream B.
The command runs until you press Ctrl-C:

```
ping 203.0.113.1 source 192.0.2.1 interval 0.2
```

In a second terminal, log in to `r2` with `docker exec -it clab-axion-r2 axion`. Disable its
interface to `r1` for a minute:

```
configure
set interfaces eth1 disable
commit confirmed 1
exit
```

`r1` loses the carrier, closes the sessions with upstream A, and uses the path through B within
a second. Stop the `ping` in the first terminal:

```
root@r1> ping 203.0.113.1 source 192.0.2.1 interval 0.2
...
seq=49 timeout
seq=50 timeout
77 sent, 75 received, 2.6% loss; min/avg/max/stddev 0.07/0.08/0.14/0.01 ms, jitter 0.01 ms
root@r1> show bgp
Neighbor           AS  State        For    IPv4  IPv6  Description
198.51.100.5    64500  Idle         7s        -     -  Upstream A
203.0.113.5     64510  Established  1m36s     2     -  Upstream B
2001:db8:12::2  64500  Idle         7s        -     -  Upstream A
2001:db8:13::2  64510  Established  1m36s     -     2  Upstream B
root@r1> show route 203.0.113.1
  Prefix          Protocol  Next hop     Interface  Age  AS path
* 203.0.113.0/24  BGP       203.0.113.5  eth2       25s  64510
```

Two packets were lost in this example. The number differs, and can be zero. Failures without a loss
of the carrier are only noticed when the hold time expires, or sooner with
[BFD](bgp.md#session-options).

`r2` enables the interface again after a minute. The sessions return on their own, which can take
two more minutes. To restart them immediately, enter on `r1`, and confirm with `yes`:

```
clear bgp neighbor 198.51.100.5
```

Restart the IPv6 session as well, and confirm with `yes`:

```
clear bgp neighbor 2001:db8:12::2
```

### 4. Maintenance without packet loss

[Maintenance mode](maintenance-mode.md) moves the traffic before you work on a link. Wait until
`show bgp` on `r1` lists four established sessions, and start the same `ping` again.

1. In another terminal, log in to `r1`, and drain the interface to upstream A:

```
request maintenance start interface eth1 text "new optics" minutes 30
show maintenance
show route 203.0.113.1
```

The sessions are still established, but the traffic uses the path through B:

```
root@r1> show maintenance
Interface eth1, draining
  Since:   2027-01-02 17:54:53 UTC, 4s
  Until:   2027-01-02 18:24:53 UTC
  Text:    new optics
  Input:   920 bps
  Output:  1.60 kbps
  Neighbor        State        Active  Advertised    Input     Output  Interface
  198.51.100.5    Established       0           1  920 bps  1.60 kbps  eth1
  2001:db8:12::2  Established       0           1  920 bps  1.60 kbps  eth1
root@r1> show route 203.0.113.1
  Prefix          Protocol  Next hop      Interface  Age    AS path
* 203.0.113.0/24  BGP       203.0.113.5   eth2       1m52s  64510
  203.0.113.0/24  BGP       198.51.100.5  eth1       6s     64500 64510
```

2. On `r2`, disable the interface again with the commands of step 3.
3. Stop the `ping` on `r1`. No packet was lost:

```
root@r1> ping 203.0.113.1 source 192.0.2.1 interval 0.2
...
146 sent, 146 received, 0.0% loss; min/avg/max/stddev 0.06/0.09/1.31/0.10 ms, jitter 0.02 ms
```

4. After a minute, when `r2` has enabled the interface again, restart both sessions as in step 3: one
   command after the other, each confirmed with `yes`. Then return to service:

```
request maintenance stop interface eth1
```

### Continue

| Topic | Command on `r1` |
|---|---|
| Live view of the router, its sessions, and its interfaces. Exit with `q` | `monitor`, `monitor bgp`, `monitor interfaces` |
| Routes that `r1` advertises: only its own networks | `show route advertised neighbor 198.51.100.5` |
| Firewall. Only the configured neighbors can reach BGP, without any rule | `show firewall` |
| Output for programs | `show bgp \| display json` |
| History of the configuration | `show system commit` |

See the [task index](tasks.md) for everything else, or load one of the [configuration
examples](examples.md).

## Lab with FRR

`frr.clab.yml` connects the axion router `edge1` to a provider that runs [FRR](https://frrouting.org),
with IPv4 and IPv6. Deploy it from the same directory. It can run at the same time as the first lab:

```sh
sudo containerlab deploy -t frr.clab.yml
```

```
   edge1 (axion) eth1 ---------- eth1 provider (FRR)
   AS 64496                           AS 64500
   192.0.2.0/24                       198.51.100.0/24    203.0.113.0/24
   2001:db8:1::/48                    2001:db8:2::/48    2001:db8:3::/48
```

Log in to each router:

```sh
docker exec -it clab-frr-edge1 axion
docker exec -it clab-frr-provider vtysh
```

The provider also advertises prefixes that do not belong on the internet, or that are too specific.
The policy `PROVIDER-IN` of `edge1` rejects them:

```
root@edge1> show route filtered
  Prefix            Protocol  Next hop      Interface  Age  AS path
* 10.0.0.0/8        BGP       198.51.100.5  eth1       6s   64500
* 203.0.113.128/25  BGP       198.51.100.5  eth1       6s   64500
root@edge1> show route filtered inet6
  Prefix             Protocol  Next hop        Interface  Age  AS path
* 2001:db8:3:1::/64  BGP       2001:db8:12::2  eth1       7s   64500
* fd00::/8           BGP       2001:db8:12::2  eth1       7s   64500
```

* `show route bgp` lists the accepted routes, and `show bgp neighbor 198.51.100.5` the number of
  accepted and rejected ones. For a complete import policy, see [Dual-homed edge
  router](bgp.md#dual-homed-edge-router).
* On the provider, `show bgp ipv4 unicast` lists the prefix 192.0.2.0/24 that `edge1` advertises.
* To use your own FRR configuration, change `frr/frr.conf`. The directory is mounted read-only, so
  `write memory` in `vtysh` does not work.

## Access from the host

`eth0` is the management interface of containerlab. Do not configure it. The links of the topology
start at `eth1`.

SSH and the API are disabled by default. Enable them, and add a user. Use your own password:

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
* In the examples, `external-access: false` keeps containerlab from opening the management network to
  other machines. Without it, as in your own topologies, other machines may reach this network.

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
* The `.iso`, `.qcow2`, and `.img` files are for machines, and not for containerlab.
* To use a fixed version instead of `latest`, see [Get the image](containers.md#get-the-image).

## Restart and remove a lab

| Task | Command |
|---|---|
| List the routers | `sudo containerlab inspect -t axion.clab.yml` |
| Restart a router | `sudo containerlab restart -t axion.clab.yml --node r1`. Sessions can take a minute to return |
| Use another image | Change `image`, then run `destroy` and `deploy` |
| Use your own build in the examples | `sudo AXION_IMAGE=axion:latest containerlab deploy -t axion.clab.yml` |
| Update the image | `docker pull ghcr.io/routedbits/axion:latest`, then run `destroy` and `deploy` |

Remove both labs. Named volumes are kept:

```sh
sudo containerlab destroy --cleanup -t axion.clab.yml
sudo containerlab destroy --cleanup -t frr.clab.yml
```

## Troubleshooting

| Problem | Solution |
|---|---|
| `permission denied` for the Docker socket | Use `sudo docker exec`, or add your user to the group `docker` and log in again. Members of this group have root rights on the host |
| A router only has the interface `eth0` | It was restarted with `docker restart` or `request system reboot`, which removes the links. Destroy and deploy the lab again |
| A session is not established | `show bgp neighbor` contains the last error, and `show interfaces` the state of the link |
| A commit with a routing instance or a tunnel fails | The module is not loaded on the host: `sudo modprobe -a vrf wireguard`. See [Kernel modules](containers.md#kernel-modules) |
| The startup configuration is not used | It is only read if the router has no configuration yet. `docker logs clab-axion-r1` contains errors in it. `eth1: does not exist` at the start is normal, because containerlab adds the links afterward |

### macOS and Windows

containerlab requires Linux:

* **Windows:** use WSL 2, see [containerlab on Windows](https://containerlab.dev/windows/). Kernel
  modules depend on the kernel of WSL.
* **macOS:** use a Linux virtual machine, see [containerlab on
  macOS](https://containerlab.dev/macos/). On a Mac with an Apple processor, this must be a virtual
  machine that emulates x86-64, because there is no image for ARM.

Neither has been tested with axion.

## Limitations

| Topic | Difference from a machine that boots axion |
|---|---|
| Image slots, upgrade, installation | Not available. `show system software` is empty |
| Kernel | Version and settings of the host. Some functions require [modules](containers.md#kernel-modules) there |
| Clock | Clock of the host |
| Memory | `show system memory` shows the memory of the host. Memory protection is not active |
| Interfaces | Virtual, without speed, duplex, or pluggable modules. A link has an MTU of 1500 unless you configure a different one on both ends |
| `eth0` | Default route and name servers from Docker, see [Interfaces and addresses](containers.md#interfaces-and-addresses) |
| Performance | Not comparable with a machine |

Tested with containerlab 0.84. Running the disk image as a virtual machine in containerlab has not
been tested.
