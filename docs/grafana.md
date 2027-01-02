# Grafana dashboards

Two dashboards and a file with alert rules for the [metrics](monitoring.md#metrics) and logs of the
router. They show the health of all routers, the state of sessions and links, the traffic, and the
changes before a problem. No agent or exporter is required.

* [Dashboards](#dashboards): all routers, and details of one
* [Send metrics and logs](#send-metrics-and-logs): remote write or scraping
* [Import the dashboards](#import-the-dashboards): in Grafana, or from files
* [Alerts](#alerts): rules for Prometheus
* [Limitations and notes](#limitations-and-notes): how values are calculated

## Dashboards

**axion fleet** lists all routers in one table, and all current problems. Click a router to open
its dashboard.

![All routers: what needs attention, a table of the routers, traffic and route updates](images/grafana-fleet.webp)

**axion router** shows one router. The first rows summarize its health, and the rest provides
details:

| Section | Content |
|---|---|
| First rows | Problems, sessions, links, processors, memory, clock, traffic |
| BGP | State, age, and changes of each session, routes compared with the limit, updates and withdrawals by neighbor, size of the routing table, RPKI caches, BMP collectors, memory of the routing daemon |
| Interfaces | Traffic, utilization, packets, errors, drops, link failures, members of aggregated interfaces, and a graph for each interface |
| Traffic classes | Rate, drops, and delay, compared with the guaranteed and maximum rates |
| Optics | Light level, bias current, temperature, and voltage of each module, with the limits of its vendor |
| Firewall, NAT and logins | Packets dropped by the control plane protection, packets by term, connections by rule, failed logins |
| Services | Gateway checks, VRRP, DNS zones and their signatures, dynamic DNS, WireGuard, DHCP relay, sFlow |
| System | Each processor, memory, services and their restarts, certificates, backups, clock |
| Logs | Logs of the router and BIRD, with a search field |

![One router while a transit is down: the problems, and the state of all BGP sessions over time](images/grafana-router.webp)

Vertical lines in all graphs mark events. Point to the foot of a line to see details:

| Color | Event |
|---|---|
| Red, green | BGP session down, up |
| Orange | Link change |
| Purple | Restart |
| Blue | Commit |

![Traffic and state of the interfaces of a router, with a link that was down for a while](images/grafana-interfaces.webp)

![Traffic classes of a saturated connection, and the services of a router](images/grafana-services.webp)

The pictures are from a lab with containers, which have no optical modules and no link speed. The
speeds and the module in the pictures are simulated.

## Send metrics and logs

The dashboards identify a router by the label `instance`. With remote write, and in the logs, this
is the `host-name`. The label `site` is optional:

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

* Each `host-name` must be unique within a site. Two routers with the same name appear as one.
* Send or scrape at least once per minute. With a longer `interval`, rates remain empty, and
  healthy routers are reported as silent.
* Prometheus accepts remote write if it is started with `--web.enable-remote-write-receiver`.
* Loki is optional. It provides the logs, and the lines that mark commits.

If Prometheus [scrapes](monitoring.md#scraping) the routers, `instance` is the address of the
router by default. Set it to the `host-name`, so that the dashboards show names and find the logs
of the router:

```yaml
scrape_configs:
  - job_name: axion
    static_configs:
      - targets: ["192.0.2.10:9100"]
        labels: {instance: edge1, site: fra1}
      - targets: ["192.0.2.20:9100"]
        labels: {instance: edge2, site: fra1}
```

You can use both methods, but only one for each router. Otherwise, the router appears twice.

## Import the dashboards

The dashboards were created with Grafana 12 and require no plugins.

1. Download [axion-fleet.json](../examples/grafana/axion-fleet.json) and
   [axion-router.json](../examples/grafana/axion-router.json).
2. In Grafana, open *Dashboards, New, Import*, and upload the first file.
3. Select the Prometheus data source that contains the metrics, and choose *Import*.
4. Repeat these steps with the second file. The dashboards link to each other.

If you have several data sources for logs or metrics, select the correct one at the top of the
dashboard, and save the dashboard.

The files also work with the
[provisioning](https://grafana.com/docs/grafana/latest/administration/provisioning/) of Grafana
without changes. Place them in the directory of a provider.

To update, import the new files and confirm the replacement. Save your own changes under a
different name first.

## Alerts

[axion-alerts.yml](../examples/grafana/axion-alerts.yml) contains rules for Prometheus, Mimir, and
compatible systems. Reference it in `prometheus.yml`, and restart or reload Prometheus:

```yaml
rule_files:
  - axion-alerts.yml
```

Prometheus displays the alerts. To send notifications, use an
[Alertmanager](https://prometheus.io/docs/alerting/latest/alertmanager/).

*Needs attention* in both dashboards uses the same conditions and limits, but shows a problem
immediately, while an alert waits for a period first.

| Alert | Condition |
|---|---|
| `AxionRouterSilent` | A router that sent metrics in the last day no longer sends any |
| `AxionBgpSessionDown` | A session is down, and not in [maintenance mode](maintenance-mode.md) |
| `AxionBgpSessionFlaps` | A session changed more than four times in half an hour |
| `AxionBgpPrefixLimit` | More than 90 % of a prefix limit is used |
| `AxionBgpHeld` | The router stopped BGP because of [insufficient memory](memory.md#memory-protection) |
| `AxionRoutingConnectionDown` | The connection to an RPKI cache or BMP collector is down |
| `AxionLinkDown` | An interface that carried traffic in the last day is down, and not in [maintenance mode](maintenance-mode.md#drain-an-interface) |
| `AxionLinkFlaps` | A link changed more than four times in half an hour |
| `AxionBundleMemberDown` | A member of an aggregated interface carries no traffic |
| `AxionInterfaceErrors` | An interface receives damaged packets |
| `AxionInterfaceFull` | More than 90 % of the speed of a link is used for ten minutes |
| `AxionOpticsLimit` | Light level, bias current, temperature, or voltage of a module exceeds its limits. Interfaces that are down are excluded |
| `AxionDnsDown` | A DNS server does not respond |
| `AxionDnsZoneNotLoaded` | A DNS server does not serve the latest contents of a zone |
| `AxionDnsSignaturesExpire` | DNSSEC signatures of a zone were not renewed |
| `AxionGatewayDown` | The gateway of a static route does not respond, and is not on an interface in [maintenance mode](maintenance-mode.md#drain-an-interface) |
| `AxionVrrpDown` | The router cannot participate in a VRRP group |
| `AxionLoginFailures` | Many logins fail, such as in a password attack |
| `AxionDynamicDnsFails` | A dynamic DNS name may not have the current addresses of its interface |
| `AxionBackupFails` | The configuration, or the contents of zones, cannot be pushed to git |
| `AxionCertificateExpires` | A certificate expires in less than a week |
| `AxionAuthorityExpires` | A [private CA](certificates.md#private-certificate-authorities) expires in less than 30 days |
| `AxionCertificateInvalid` | A configured certificate is missing or invalid |
| `AxionServiceUnhealthy` | A service, or a part of the management daemon, is not healthy |
| `AxionServiceRestarts` | A service, or a part of the management daemon, failed in the last hour. A restart of the daemon itself is excluded |
| `AxionMemoryLow` | Less than 10 % of the memory is available |
| `AxionClockNotSynchronized` | NTP servers are configured, but the clock is not synchronized |
| `AxionMetricsIncomplete` | The router cannot collect some of its metrics |
| `AxionRouterRestarted` | The router started less than 15 minutes ago |

The label `severity` is `critical`, `warning`, or `info`. To change a limit, change it in the rules
and in the dashboards.

## Limitations and notes

* **Features that are not configured** are shown as such, for example `No VRRP groups`. This is not
  an error.
* **Lost links** are interfaces that were up within the last 24 hours. Unused ports are not
  included, and a link that stays down is removed from the list after a day.
* **A removed or renamed router** is reported as silent for a day. An interface that you `disable`
  is also reported as a lost link for a day.
* **A session with `disable` is reported as down.** Use [maintenance mode](maintenance-mode.md) for
  temporary work, or delete the neighbor.
* *Packets by filter and term* counts all packets that a term matched. The metrics do not contain
  the action of the term.
* The total traffic is the sum of physical interfaces. Traffic that passes two of your routers
  counts twice in the fleet dashboard.
* Without a link speed, as in many virtual machines, utilization in percent and the alert for a
  saturated link are not available.
* Containers report the clock and the processors of their host.
* Graphs show rates over at least four samples. If the `interval` of the router is not 15 seconds,
  set the same *Scrape interval* in the data source of Grafana.
