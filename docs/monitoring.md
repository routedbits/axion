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

`show metrics` prints all metrics. Useful alerts:

| Expression | Meaning |
|---|---|
| `axion_bgp_session_up == 0` | A session is down |
| `rate(axion_interface_errors_total[5m]) > 0` | Errors on an interface |
| `axion_pluggable_state > 0` | Light, bias, temperature or voltage of a module is beyond its limits: 1 warning, 2 alarm |
| `axion_dns_up == 0` | A DNS server does not answer |
| `axion_dns_signatures_expiry_seconds - time() < 5 * 86400` | Signatures of a zone were not renewed |
| `axion_gateway_up == 0` | The gateway of a static route does not answer |
| `axion_routing_connection_up == 0` | An RPKI cache or BMP collector is gone |
| `rate(axion_login_failures_total[10m]) > 0.1` | Somebody guesses |
| `axion_dynamic_dns_success == 0` | A name in DNS may not have the addresses of its interface |
| `axion_backup_success == 0` | The configuration, or contents of zones, cannot be pushed to git |
| `axion_certificate_expiry_seconds - time() < 86400 * 7` | A certificate was not renewed |
| `axion_certificate_authority_expiry_seconds - time() < 86400 * 30` | A private authority expires |
| `increase(axion_service_restarts_total[1h]) > 0` | A service or a part of the daemon failed |

## Who uses the bandwidth

With sFlow, the router sends samples of packets to a collector, which shows the addresses,
networks and protocols behind the traffic. Collectors are for example
[Akvorado](https://github.com/akvorado/akvorado), ntopng and pmacct.

```axion
interfaces {
    eth0 {
        description "Internet";
        family inet {
            address 192.0.2.2/30;
        }
    }
}
telemetry {
    sflow {
        sample-rate 1000;
        agent-address 192.0.2.2;
        collector flows {
            address 198.51.100.20;
        }
        interface eth0;
    }
}
```

One of 1000 packets, chosen at random, is sent: its first 128 bytes, its length and the
interface. The collector multiplies. Every 30 seconds, the counters of these interfaces
follow.

* **On a router with one uplink**, sample only that, as above. It sees what arrives and what
  leaves.
* **To see all traffic**, sample all interfaces with `direction incoming`. Each packet is then
  counted once. With both directions, or with a unit and the card below it, it would be counted
  twice.
* **The rate:** 1000 is good up to about 1 Gbit/s. Use 10000 for 10 Gbit/s and more, and 100
  for a slow line. Large flows are accurate with any rate, small ones may not be seen.
* `agent-address` is how the collector knows this router. Without it, this is the address that
  the first connection to a collector came from, until the configuration changes.
* A collector can be in a [routing instance](vrf.md): `routing-instance mgmt`. There can be up
  to four.

**The samples are not encrypted.** They show who talks to whom, and the beginning of what is
not encrypted itself. If you sample a WireGuard interface, this is the beginning of what the
tunnel protects. Use a network for management or a tunnel, if the collector is elsewhere.

`show sflow` tells what was sent, and by which number a collector knows an interface:

```
admin@edge1> show sflow
Agent address: 192.0.2.2
Lost samples:  0

Interface  Index  Rate    Samples
eth0       2      1/1000  81,234

Collector flows
  Address:   198.51.100.20:6343
  Datagrams: 13,539 sent, 0 failed
```

* Nothing is stored for each connection, so an attack does not use up the memory. At most
  5000 packets per second are sampled. The others are in `Lost samples`, and the collector
  learns their number. Use a higher `sample-rate` if this happens all the time.
* Network cards and the kernel join packets of one connection to large ones. They count as one
  packet, so the number of bytes is right, and the number of packets may be too low.
* The length is what the packet says. If that is a lie, it is at most wrong by a factor of two.
* Samples have no AS numbers and next hops. Collectors find them from a BGP session or a
  database.
* `telemetry` sends the rest: [logs](#logs) and [metrics](#metrics).
