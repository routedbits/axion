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
* With more than one network, Docker may swap the interfaces when it restarts a
  container. Give them names (Docker 28 or later):
  `docker network connect --driver-opt com.docker.network.endpoint.ifname=eth1 NETWORK r1`.
* The log also goes to `docker logs`.
* WireGuard and routing instances need the modules `wireguard` and `vrf` of the
  host.
* Upgrades are done with a new container image.

## containerlab

[examples/containerlab](../examples/containerlab/axion.clab.yml) has two routers
with a BGP session:

```sh
sudo containerlab deploy -t examples/containerlab/axion.clab.yml
docker exec -it clab-axion-r1 axion show bgp
```

`eth0` is the management interface of containerlab; leave it out of the
configuration. Links start at `eth1`. To reach the API or SSH from the host, add
a user and the service to `startup.conf`.
