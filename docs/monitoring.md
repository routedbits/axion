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
