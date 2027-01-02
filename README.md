<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
  <img src="docs/logo-light.svg" alt="axion" width="480">
</picture></p>

# axion

> **Pre-release, and an experimental hobby project.** A few people build axion in their
> spare time. There is no stable release yet: the configuration, commands and API may still
> change, and things may break. Try it in a lab first, and do not rely on it where an outage
> would hurt. Help comes as time allows, without any promise. Bug reports and ideas are
> welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).

A lightweight, immutable software router for virtual machines, physical servers,
and containers. Manage it from a full command line, or automate it through its API.

* **Routing:** [BIRD 3](https://bird.network.cz) with BGP for IPv4 and IPv6,
  routing instances (VRF), route policies with parameters and variables, RPKI,
  BFD, BMP, graceful restart, listen ranges, add-path.
* **Configuration with a safety net:** hierarchical, with a candidate, `commit`,
  `commit confirmed`, `rollback` and `show | compare`.
* **Command line and API:** an interactive command line with completion, help, and
  live displays. Everything it can do is also available through the HTTP API, with
  JSON output for scripts and automation.
* **Safe by default:** external BGP sessions exchange nothing without a policy.
  The router answers BGP only to configured neighbors and limits floods. SSH
  takes keys only and requires post-quantum key exchange.
* **Immutable:** a signed, read-only image of about 40 MB. Two slots: an image
  that does not start falls back to the one before.
* **Observable:** live displays of bandwidth and sessions, ping, traceroute,
  mtr, packet capture, searchable logs. Logs go to Loki or syslog, metrics to
  Prometheus by remote write. [Grafana dashboards and alerts](docs/grafana.md) for routers
  and peerings are included.
* **Self-healing:** crashed or hanging services are restarted.
* **Available as a container** for labs and tests.

```
admin@edge1> show bgp
admin@edge1> monitor interfaces
admin@edge1> show route 192.0.2.1 | display json
admin@edge1> configure
[edit]
admin@edge1# set interfaces eth0 family inet dhcp
[edit]
admin@edge1# commit confirmed 5
```

A router with one transit provider:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.10/24;
        }
    }
}
routing-options {
    router-id 192.0.2.10;
    autonomous-system 65010;
    static {
        198.51.100.0/24 {
            discard;
        }
    }
}
policy-options {
    prefix-list OURS {
        prefix 198.51.100.0/24;
    }
    policy-statement ANNOUNCE {
        term ours {
            from {
                prefix-list OURS;
            }
            then accept;
        }
        term rest {
            then reject;
        }
    }
    policy-statement ACCEPT {
        term all {
            then accept;
        }
    }
}
protocols {
    bgp {
        group transit {
            type external;
            import ACCEPT;
            export ANNOUNCE;
            family inet {
                prefix-limit 1300000;
            }
            neighbor 192.0.2.1 {
                peer-as 65001;
            }
        }
    }
}
```

## Try it in a lab

Three routers with BGP on one Linux machine, with Docker and
[containerlab](https://containerlab.dev/install/):

```sh
curl -fsSL https://github.com/routedbits/axion/archive/refs/heads/main.tar.gz |
  tar -xz --strip-components=2 axion-main/examples/containerlab
cd containerlab
sudo containerlab deploy -t axion.clab.yml
docker exec -it clab-axion-r1 axion
```

[Try axion in a lab](docs/containerlab.md) has a guided tour: path selection, `commit confirmed`,
a link failure, and maintenance without packet loss.

## Build and install

```sh
make image      # out/axion-<version>.iso, .qcow2 and .img
make container  # axion:latest, and as a file next to them
```

The same image runs in virtual machines and on physical servers.

This needs only Docker and make. Continue with
[Getting started](docs/getting-started.md).

## Documentation

The [task index](docs/tasks.md) lists common tasks, and where they are described. The
[configuration examples](docs/examples.md) are complete configurations for typical networks.
On the router, `help` displays the same manual, and `help configuration` the statements.

| Topic | Pages |
|---|---|
| Getting started | [Installation](docs/getting-started.md), [try axion in a lab](docs/containerlab.md), [command line](docs/command-line.md), [configuration management](docs/configuration-management.md) |
| System management | [Users, SSH, API, time](docs/management.md), [TLS certificates](docs/certificates.md), [configuration backup](docs/backup.md) |
| Interfaces | [Interfaces and VLANs](docs/interfaces.md), [IP addressing](docs/addresses.md), [link aggregation and bridging](docs/bridges.md), [tunnels](docs/tunnels.md) |
| Routing | [Static routes](docs/static.md), [BGP](docs/bgp.md), [routing policy](docs/policy.md), [route lookup](docs/routes.md), [routing instances](docs/vrf.md) |
| Security | [Firewall](docs/firewall.md), [NAT](docs/nat.md), [RPKI](docs/rpki.md) |
| Services | [Authoritative DNS](docs/dns.md), [dynamic DNS](docs/dynamic-dns.md), [DHCP relay](docs/dhcp-relay.md) |
| High availability | [VRRP](docs/vrrp.md), [maintenance mode](docs/maintenance-mode.md) |
| Quality of service | [Shaping, traffic classes, policing](docs/qos.md) |
| Monitoring | [Logging and metrics](docs/monitoring.md), [sFlow](docs/sflow.md), [BMP](docs/bmp.md), [Grafana dashboards](docs/grafana.md), [system health](docs/system-health.md) |
| Troubleshooting | [Commands by symptom](docs/troubleshooting.md), [throughput tests](docs/speed-test.md) |
| Software | [Upgrade and recovery](docs/upgrade.md), [release notes](docs/releases.md) |
| Deployment | [Memory](docs/memory.md), [performance](docs/performance.md), [virtual machines](docs/virtual-machines.md), [containers](docs/containers.md) |
| Reference | [Configuration](docs/reference/configuration.md), [commands](docs/reference/cli.md), [API](docs/api.md) |
| Development | [Architecture](docs/architecture.md), [building and releasing](docs/maintenance.md) |

## Development

`make test` runs unit and integration tests with the real BIRD, nftables and
kernel; `make e2e` boots the images in virtual machines. [CONTRIBUTING.md](CONTRIBUTING.md)
says how to take part, [AGENTS.md](AGENTS.md) has the conventions, for people and agents alike.

## License

axion is free software under the [GNU General Public License](LICENSE), version 3 or, at your
option, any later version. It comes without any warranty. Whoever passes on axion, changed or
not, has to offer its source under the same license.

The images also contain software of others under licenses of their own, such as Linux, BIRD and
nftables: `show system packages` lists them. Their license texts are in
`/usr/share/axion/licenses.txt` of each image, and next to the files of each
[release](https://github.com/routedbits/axion/releases) as `axion-<version>.licenses.txt`. The
matching source, with our changes, is there as well: `axion-<version>-sources.tar`, also for the
container image. Our changes to BIRD in `build/bird` have the license of BIRD, GPL version 2 or
later. So do our programs that run in the Linux kernel, in `internal/nat64/bpf`.
