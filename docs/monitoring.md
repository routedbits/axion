# Logging and metrics

The router keeps a local log, sends logs to syslog and Loki, and provides metrics for Prometheus.
All statements are in the [reference](reference/configuration.md#telemetry). Related pages:
[Grafana dashboards](grafana.md) with alert rules, [sFlow](sflow.md) for traffic analysis, and
[BMP](bmp.md) for BGP monitoring.

## Logging

The local log is kept in memory, 1 MiB by default. It contains messages of the kernel, BIRD, the
firewall, and the router itself:

```
show log                                    the last 200 messages
show log source bird level warning          one source, this level and above
show log since 1h match "192.0.2.1"         a time range and a regular expression
monitor log source firewall                 live messages
```

```
admin@edge1> show log last 3
2027-01-02T13:03:10.158Z info    bird     Enabling protocol bgp_192_0_2_5
2027-01-02T13:03:10.158Z info    bird     Reconfigured
2027-01-02T13:03:10.176Z info    axion    commit user=admin comment="Provider B back" confirm=0s
```

Times are in UTC. A time in this format can follow `since`:
`show log since 2027-01-15T09:30:00.000Z`.

**The local log is lost at a reboot.** Send it to a server to keep it:

```axion
telemetry {
    logging {
        buffer-size 2048;
        syslog central {
            address logs.example.net;
            transport tls;
            level notice;
        }
        loki grafana {
            url https://loki.example.net/loki/api/v1/push;
            username 12345;
            password "secret";
            level info;
            source [ bird axion kernel ];
            label site {
                value fra1;
            }
        }
    }
}
```

* `level` and `source` select the messages for each destination. `label` adds labels in Loki.
* If the server uses a certificate from a private CA, [install the
  CA](certificates.md#private-certificate-authorities). If it requires a certificate from the
  router, see [Client certificates](certificates.md#client-certificates).
* A destination can be in a [routing instance](vrf.md#connections-to-configured-servers).

## Metrics

### Remote write

With Prometheus remote write, the router sends its metrics, so no inbound access is required. It
works with Prometheus, Mimir, VictoriaMetrics, and Grafana Cloud. No separate agent is needed:

```axion
telemetry {
    metrics {
        remote-write mimir {
            url https://mimir.example.net/api/v1/push;
            tenant hobby;
            bearer-token "glc_secret";
            interval 15;
            label site {
                value fra1;
            }
        }
    }
}
```

If the server does not respond, the router keeps the data for a limited time and sends it later.

| Label | Content |
|---|---|
| `instance` | `host-name` of the router, also in the logs at Loki |
| `job` | `axion` |
| `routing_instance` | [Routing instance](vrf.md) of an interface, session, or route |

Labels that you configure override `instance` and `job`.

### Scraping

Prometheus can also collect the metrics from the router, in this example from
`http://192.0.2.10:9200/metrics`. It then sets `instance` itself:

```axion
telemetry {
    metrics {
        scrape {
            enable;
            listen-address 192.0.2.10;
            port 9200;
        }
    }
}
```

`port` is optional. Without it, the router uses TCP port 9100.

**The endpoint has no authentication.** Limit `listen-address`, or use an [input
filter](firewall.md#firewall-filters). With a [certificate](certificates.md), the connection is
encrypted.

`show metrics` prints all metrics with a description.

### BGP metrics

Every session has the labels `neighbor`, `as`, `description`, and `routing_instance`. Metrics of
routes and updates also have `family`, `inet` or `inet6`.

| Metric | Content |
|---|---|
| `axion_bgp_session_up` | 1 if the session is established |
| `axion_bgp_session_state` | State as a number: 1 idle, 2 connect, 3 active, 4 open sent, 5 open confirm, 6 established |
| `axion_bgp_session_state_change_timestamp_seconds` | Time of the last change |
| `axion_bgp_session_info` | Always 1, with the labels `group`, `type` (`external` or `internal`), and `interface` if the neighbor is directly connected |
| `axion_bgp_session_down_info` | 1 while the session is down, with the label `reason` |
| `axion_bgp_routes_accepted`, `_rejected`, `_active`, `_advertised` | Number of routes. Without `keep-received`, the number of rejected routes is unknown, and `_rejected` is missing |
| `axion_bgp_routes_limit`, `_receive_limit`, `_advertise_limit` | Configured `prefix-limit`, `receive-limit`, and `advertise-limit` |
| `axion_bgp_updates_total`, `axion_bgp_withdraws_total` | Updates and withdrawals, with the label `direction` |
| `axion_bgp_updates_rejected_total` | Received updates rejected by the import policy or a limit, with the label `reason`: `policy`, or `limit` if the family has a limit |

Use `axion_bgp_session_info` to select sessions by group. This query returns the accepted routes of
all sessions in the group `transit`:

```
axion_bgp_routes_accepted
  and on (instance, routing_instance, neighbor) axion_bgp_session_info{group="transit"}
```

The `reason` of a session that is down is one of these:

| `reason` | Meaning |
|---|---|
| `disabled` | The configuration has `disable` |
| `maintenance` | Closed in [maintenance mode](maintenance-mode.md) |
| `memory` | BGP is stopped because the router has too little memory |
| `prefix_limit` | The neighbor exceeded a limit, or the router would have advertised too much |
| `neighbor_prefix_limit` | The neighbor reports that this router exceeded its limit |
| `neighbor_shutdown`, `neighbor_closed` | The neighbor shut the session down, or closed it for another reason, such as a reset |
| `hold_timer` | No messages arrived, or none could be sent, for the hold time |
| `bfd`, `link_down` | BFD or the interface reported a failure |
| `connection_refused` | The neighbor does not accept the connection, for example because it has no such session |
| `unreachable`, `connection_lost` | The neighbor does not respond, or the TCP connection was closed |
| `authentication` | The password could not be set, or the neighbor rejected the authentication |
| `wrong_as` | The AS number does not match |
| `neighbor_error`, `protocol_error` | The neighbor reported an error, or sent an invalid message |
| `connecting` | No error reported. Also if the neighbor does not respond at all, for example because the password does not match |
| `other` | Any other error |

The full text of an error is in `show bgp neighbor` and in the log.

Neighbors of a `listen-range` have metrics only while they are connected, so their number depends on
the connected neighbors.

### Number of series

The number of time series depends on the configuration, not on the number of routes or the amount of
traffic. A feature that is not configured adds no series of its own. Approximate numbers:

| Part | Series |
|---|---|
| Router with one interface and four processors | 150 |
| Each additional processor | 6 |
| Each additional interface | 12 |
| Each established BGP session with one address family | 12 |
| The same with IPv4 and IPv6 | 20 |
| Each address family with `keep-received` | 1 |
| The first limit of an address family, such as `prefix-limit` | 2 |
| Each further limit of the same family | 1 |

For example, a router with four processors, three interfaces, and ten sessions with both address
families and a `prefix-limit` for each has about 410 series. `show metrics` prints the exact list.

Each series has one sample per `interval`. With the default of 15 seconds, 410 series are about 2.4
million samples per day, and with `interval 60` about 600,000. The number of series stays the same.

In Grafana, set *Scrape interval* in the Prometheus data source to the same value as `interval`.
Otherwise, graphs of rates have gaps or are empty. Do not use more than 60 seconds with the
[dashboards and alerts](grafana.md).
