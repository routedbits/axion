# Logs and metrics

What happened on the router, how it is, and who uses the bandwidth.
All statements are in the [reference](reference/configuration.md#telemetry).

## Logs

The log is kept in memory (1 MiB by default) and contains the kernel, BIRD, the
firewall and the router itself.

```
show log                                    the last 200 messages
show log source bird level warning
show log since 1h match "192.0.2.1"
monitor log source firewall
```

Times are in UTC. Any of them can follow `since`, as it is shown:
`show log since 2027-01-15T09:30:00.000Z`.

It is lost with a reboot. Send it somewhere to keep it:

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

If the server has a certificate of an authority of your own,
[install that](certificates.md#private-certificate-authorities). If it wants one from the
router, there are [client certificates](certificates.md#client-certificates).

## Metrics

Prometheus **remote write** sends metrics, so that nothing has to reach the
router. It works with Prometheus, Mimir, VictoriaMetrics and Grafana Cloud:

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

If the other side does not answer, data is kept for a while and sent later.

In metrics and in the logs at Loki, the label `instance` is the `host-name` of the router, and
`job` is `axion`. Labels that you add win over these two. `routing_instance` is the
[routing instance](vrf.md) of an interface, a session or a route.

This takes the place of an agent such as Grafana Alloy, which needs more memory
than the rest of the router together.

Prometheus can also collect, at `http://<address>:9100/metrics`, and sets `instance`
itself. There is no login, so select an address or filter it. With a
[certificate](certificates.md) it is encrypted:

```axion
telemetry {
    metrics {
        scrape {
            enable;
            listen-address 192.0.2.10;
        }
    }
}
```

`show metrics` prints all metrics.

[Dashboards for Grafana and rules for alerts](grafana.md) are ready to use.
