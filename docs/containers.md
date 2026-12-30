# Containers

The same router, without images and slots, for labs and tests.

```sh
make container      # axion:latest
docker run -d --name r1 --cap-add NET_ADMIN --cap-add NET_BROADCAST \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  -v r1-config:/config axion:latest
docker exec -it r1 axion
```

* The configuration is kept in `/config`. If there is none,
  `/config/startup.conf` is loaded at the first start.
* Interfaces that are not configured are left alone, as they belong to Docker.
  That is why a container without any configuration has an address and reaches the
  internet: Docker gives it a default route and name servers.
  * The route is the last resort, behind every default route of the router.
    `show route` lists it as `container` while it is in use. It is never announced.
  * The name servers are used until you configure `system name-server`.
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

You need Docker, make and [containerlab](https://containerlab.dev/install/):

```sh
make container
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

### Change and remove it

`startup.conf` is only read at the first start, and mounted read-only. What you commit
is kept in the container. To keep it longer, copy the output of `show configuration` to
the `.conf` file. This removes the lab:

```sh
sudo containerlab destroy --cleanup -t examples/containerlab/axion.clab.yml
```
