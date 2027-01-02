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

A small, immutable software router for virtual machines, real servers and
containers, configured and operated through an API.

* **Routing:** [BIRD 3](https://bird.network.cz) with BGP for IPv4 and IPv6,
  routing instances (VRF), route policies with parameters and variables, RPKI,
  BFD, BMP, graceful restart, listen ranges, add-path.
* **Configuration with a safety net:** hierarchical, with a candidate, `commit`,
  `commit confirmed`, `rollback` and `show | compare`.
* **API first:** the command line is only a client of the HTTP API.
* **Safe by default:** external BGP sessions exchange nothing without a policy.
  The router answers BGP only to configured neighbors and limits floods. SSH
  takes keys only and requires post-quantum key exchange.
* **Immutable:** a signed, read-only image of about 40 MB. Two slots: an image
  that does not start falls back to the one before.
* **Observable:** live displays of bandwidth and sessions, ping, traceroute,
  mtr, packet capture, searchable logs. Logs go to Loki or syslog, metrics to
  Prometheus by remote write. [Dashboards and alerts for Grafana](docs/grafana.md) are
  included.
* **Self-healing:** crashed or hanging services are restarted.
* **Also a container** for [containerlab](docs/containers.md).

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

## Start

```sh
make image      # out/axion-<version>.iso, .qcow2 and .img
make container  # axion:latest, and as a file next to them
```

The same image runs in virtual machines and on real hardware.

This needs only Docker and make. Continue with
[Getting started](docs/getting-started.md).

## Documentation

**[What do you want to do?](docs/tasks.md)** lists tasks, and where they are explained. On the
router, `help` shows these pages, and `help configuration` the statements.

| | |
|---|---|
| [Getting started](docs/getting-started.md) | Install, first configuration, commit and rollback |
| [Interfaces](docs/interfaces.md) | Names, VLANs, shaping, offloading, LLDP |
| [Addresses](docs/addresses.md) | From the provider, for hosts, DHCP relay |
| [Bundles and bridges](docs/bridges.md) | Several cards as one, and a switch |
| [Tunnels](docs/tunnels.md) | WireGuard, GRE, IPIP, L2TPv3, VXLAN |
| [VRRP](docs/vrrp.md) | One gateway address for several routers |
| [Static routes](docs/static.md) | IPv4, IPv6, tunnels, several gateways |
| [BGP](docs/bgp.md) | Transit, peers, route reflection, RPKI, BMP, a complete hobby ASN |
| [Route policy](docs/policy.md) | Terms, parameters, variables |
| [Firewall](docs/firewall.md) | Filters, protection against floods |
| [QoS](docs/qos.md) | What goes first when a line is full, and limits |
| [DNS](docs/dns.md) | Answer for your own zones, with DNSSEC and anycast |
| [NAT](docs/nat.md) | Private networks, port forwarding, prefix translation |
| [Routing instances](docs/vrf.md) | VRFs, a separate management network |
| [Management](docs/management.md) | Users, SSH, API tokens, time, serial console, virtual machines |
| [Certificates](docs/certificates.md) | Let's Encrypt, or your own |
| [Dynamic DNS](docs/dynamic-dns.md) | Names that follow the addresses of the router |
| [Backup to git](docs/backup.md) | Each commit in a repository |
| [Logs and metrics](docs/monitoring.md) | Loki, syslog, Prometheus, sFlow |
| [Grafana dashboards](docs/grafana.md) | All routers at a glance, everything about one, alerts |
| [Operations](docs/command-line.md) | Commands, troubleshooting, upgrades, recovery |
| [Release notes](docs/releases.md) | Versions, and what they promise |
| [Maintenance](docs/maintenance.md) | Locked versions, vulnerabilities, updates |
| [API](docs/api.md) | Automation |
| [Containers](docs/containers.md) | Docker and containerlab |
| [Memory](docs/memory.md) | What a full table needs, measured |
| [Architecture](docs/architecture.md) | How it works and why |
| Reference | [Configuration](docs/reference/configuration.md), [commands](docs/reference/cli.md) |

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
later.
