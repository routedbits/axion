# Grafana dashboards

Two dashboards and a file with alert rules show what the router [measures](monitoring.md#metrics):
is it healthy, are all sessions and links up, where does the traffic go, and what changed just
before it went wrong. No agent and no exporter is needed.

* [What they show](#what-they-show): all routers, and everything about one
* [Get the data there](#get-the-data-there): remote write or scraping, and logs
* [Import them](#import-them): in Grafana, or from files
* [Alerts](#alerts): rules for Prometheus
* [Good to know](#good-to-know): what the colors and lines mean, and what is missing

## What they show

**axion fleet** has all routers in one table, and a list of everything that is wrong right now.
A click on a router opens it.

![All routers: what needs attention, a table of the routers, traffic and route updates](images/grafana-fleet.webp)

**axion router** has everything about one of them. The first lines say whether anything needs
attention, everything below explains it:

| Part | |
|---|---|
| The first lines | Problems, sessions, links, processors, memory, clock, traffic |
| BGP | State, age and changes of each session, its routes and how close it is to its limit, updates and withdrawals by neighbor, size of the routing table, RPKI caches, BMP collectors, memory of the routing daemon |
| Interfaces | Traffic, use of the link, packets, errors, drops, when a link went down, members of bundles; and a graph for each interface |
| Traffic classes | Rate, drops and delay, next to what is guaranteed and allowed |
| Optics | Light, bias, temperature and voltage of each module, with the limits of its vendor |
| Firewall, NAT and logins | What the protection of the router drops, packets by term, connections by rule, failed logins |
| Services | Gateways, VRRP, DNS zones and their signatures, names that follow an interface, WireGuard, DHCP relay, sFlow |
| System | Each processor, memory, services and their restarts, certificates, backups, clock |
| Logs | Of the router and of BIRD, with a field to search them |

![One router while a transit is down: the problems, and the state of all BGP sessions over time](images/grafana-router.webp)

Vertical lines in all graphs are changes: red and green ones are sessions that went down and up,
orange ones links, purple ones restarts, and blue ones commits. Point at the foot of one to see
what it was.

![Traffic and state of the interfaces of a router, with a link that was down for a while](images/grafana-interfaces.webp)

![Traffic classes of a line that is full, and the services of a router](images/grafana-services.webp)

The pictures are from a lab. Its routers are containers, which have neither optics nor a speed
of their links: the speeds and the module are made up.

## Get the data there

The dashboards know a router by the label `instance`. With remote write and in the logs, this is
its `host-name`, so there is nothing to configure but where to send them. `site` is optional:

```axion
system {
    host-name edge1;
}
telemetry {
    metrics {
        remote-write prometheus {
            url https://prometheus.example.net/api/v1/write;
            label site {
                value fra1;
            }
        }
    }
    logging {
        loki grafana {
            url https://loki.example.net/loki/api/v1/push;
            label site {
                value fra1;
            }
        }
    }
}
```

Each `host-name` must exist only once in a site. Two routers with the same name become one.

Send or scrape at least once a minute. With a longer `interval`, rates stay empty, and healthy
routers count as silent.

Prometheus itself accepts this if it was started with `--web.enable-remote-write-receiver`.

If Prometheus [collects](monitoring.md#metrics) instead, `instance` is the address of the router.
Set the `host-name` as below to see names, and to find the logs of the router:

```yaml
scrape_configs:
  - job_name: axion
    static_configs:
      - targets: ["192.0.2.10:9100"]
        labels: {instance: edge1, site: fra1}
      - targets: ["192.0.2.20:9100"]
        labels: {instance: edge2, site: fra1}
```

Both ways can be mixed, but not for the same router: it would be there twice. Loki is optional:
it has the logs, and the lines for commits.

## Import them

They were made with Grafana 12. Nothing has to be installed in it.

1. Download [axion-fleet.json](../examples/grafana/axion-fleet.json) and
   [axion-router.json](../examples/grafana/axion-router.json).
2. In Grafana, open *Dashboards, New, Import*, and upload the first file.
3. Select the Prometheus that has the metrics, and *Import*.
4. Do the same with the other file. The two find each other.

If there are several data sources for logs, select the right one at the top of the dashboard,
and save it.

The files also work with the
[provisioning](https://grafana.com/docs/grafana/latest/administration/provisioning/) of Grafana,
without any change: put them into the directory of a provider. If there is more than one
Prometheus, select the right one at the top of the dashboards.

To update, import the new files again and confirm that they replace the old ones. Save your own
changes under another name before.

## Alerts

[axion-alerts.yml](../examples/grafana/axion-alerts.yml) has rules for Prometheus, Mimir and
others. Name it in `prometheus.yml`:

```yaml
rule_files:
  - axion-alerts.yml
```

Prometheus reads it after a restart or reload. It shows the alerts itself, but an
[Alertmanager](https://prometheus.io/docs/alerting/latest/alertmanager/) is needed to notify
somebody.

*Needs attention* in both dashboards is the same list with the same limits. It shows at once what
an alert waits for.

| Alert | |
|---|---|
| `AxionRouterSilent` | A router that sent metrics in the last day sends none |
| `AxionBgpSessionDown` | A session is down, and not in [maintenance](operations.md#take-a-router-out-of-service) |
| `AxionBgpSessionFlaps` | A session changed more than four times in half an hour |
| `AxionBgpPrefixLimit` | More than 90 % of a prefix limit are used |
| `AxionBgpHeld` | The router has stopped BGP, as its memory did not suffice |
| `AxionRoutingConnectionDown` | An RPKI cache or BMP collector is gone |
| `AxionLinkDown` | An interface that passed traffic in the last day does not, and is not in [maintenance](operations.md#an-interface) |
| `AxionLinkFlaps` | A link changed more than four times in half an hour |
| `AxionBundleMemberDown` | A member of a bundle carries no traffic |
| `AxionInterfaceErrors` | Packets arrive damaged |
| `AxionInterfaceFull` | More than 90 % of the speed of a link are used for ten minutes |
| `AxionOpticsLimit` | Light, bias, temperature or voltage of a module is beyond its limits. Interfaces that are down do not count |
| `AxionDnsDown` | A DNS server does not answer |
| `AxionDnsZoneNotLoaded` | A DNS server does not have the newest contents of a zone |
| `AxionDnsSignaturesExpire` | Signatures of a zone were not renewed |
| `AxionGatewayDown` | The gateway of a static route does not answer, and is not on an interface in [maintenance](operations.md#an-interface) |
| `AxionVrrpDown` | The router cannot take part in a VRRP group |
| `AxionLoginFailures` | Somebody guesses passwords |
| `AxionDynamicDnsFails` | A name in DNS may not have the addresses of its interface |
| `AxionBackupFails` | The configuration, or contents of zones, cannot be pushed to git |
| `AxionCertificateExpires` | A certificate has less than a week left |
| `AxionAuthorityExpires` | A [private authority](certificates.md#private-certificate-authorities) has less than 30 days left |
| `AxionCertificateInvalid` | There is no valid certificate |
| `AxionServiceUnhealthy` | A service, or a part of the daemon, does not work |
| `AxionServiceRestarts` | A service, or a part of the daemon, failed in the last hour. A restart of the daemon itself does not count |
| `AxionMemoryLow` | Less than a tenth of the memory is available |
| `AxionClockNotSynchronized` | NTP servers are configured, but the clock does not follow them |
| `AxionMetricsIncomplete` | The router cannot collect a part of its metrics |
| `AxionRouterRestarted` | The router started less than 15 minutes ago |

The label `severity` is `critical`, `warning` or `info`. Change the limits as you like, in the
rules and in the dashboards.

## Good to know

* **What is not configured says so**, such as `No VRRP groups`. It is not a failure.
* **Lost links** are interfaces that worked in the last 24 hours. A free port is none, and a link
  that stays down is forgotten after a day.
* **A router that you remove or rename is silent for a day**, then it is forgotten. The same goes
  for an interface that you `disable`: it is a lost link for a day.
* **A session that you `disable` counts as down.** Use
  [maintenance](operations.md#take-a-router-out-of-service) for work, or delete the neighbor.
* *Packets by filter and term* counts all packets that a term matched. Whether it accepts or
  drops them is not part of the metrics.
* The total traffic is that of physical interfaces. What passes two of your routers counts twice
  in the fleet.
* Without a *speed*, as in many virtual machines, there is no use in percent and no alert about a
  full link.
* Containers use the clock and the processors of their host.
* The graphs show rates over at least four samples. If the `interval` of the router is not 15
  seconds, set the same *Scrape interval* in the data source of Grafana.
