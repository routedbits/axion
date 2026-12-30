# Management

## Users

| Class | May |
|---|---|
| `read-only` | See everything but secrets |
| `operator` | Also ping, capture packets, restart services and sessions, upgrade, reboot |
| `super-user` | Everything |

As soon as a user exists, the console asks for a login. At least one user must
be a `super-user` with a password. If you lose it, see
[Recovery](operations.md#recovery).

## SSH

```junos
system {
    login {
        user admin {
            class super-user;
            authentication {
                plain-text-password "correct horse battery";
                ssh-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@laptop";
            }
        }
    }
    services {
        ssh {
            enable;
        }
    }
}
```

The defaults follow current practice: only keys (Ed25519, ECDSA, or RSA with at
least 3072 bits), modern ciphers, and **only key exchange that also resists
quantum computers** (ML-KEM-768 with X25519).

| If | Then |
|---|---|
| Your OpenSSH is older than 9.9 and says "no matching key exchange method" | Upgrade it, or set `allow-classical-key-exchange` |
| You want passwords as well | `allow-passwords` |

Commands work directly: `ssh admin@edge1 show bgp`, or
`ssh admin@edge1 'show interfaces | display json' | jq`. There is no shell, no
SFTP and no port forwarding. `show system` prints the fingerprint of the host
key; compare it at the first connection.

## API

```junos
system {
    login {
        user admin {
            class super-user;
            authentication {
                plain-text-password "correct horse battery";
            }
        }
    }
    services {
        api {
            enable;
            listen-address [ 192.0.2.10 2001:db8:1::10 ];
            port 8443;
            token ansible {
                class super-user;
                hash 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8;
            }
        }
    }
}
```

`request api-token` generates a token and prints the statements to enable it.
The router only stores its hash. See [API](api.md).

The command line works from another machine as well, with the same binary:

```sh
axion -router edge1.example.net -fingerprint <sha256> show bgp
```

The certificate is self-signed; `show system` prints its fingerprint.

## Messages

```junos
system {
    login {
        banner "Authorized access only.\nAll actions are logged.";
        message "Provider contact: noc@example.net";
    }
}
```

`banner` is shown before the login, `message` after it. After an interactive
login follows a summary of a few lines: version, uptime, memory, BGP sessions,
and only if there is a problem, what is wrong. `hide-status` turns it off.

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

```junos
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

## Metrics

Prometheus **remote write** sends metrics, so that nothing has to reach the
router. It works with Prometheus, Mimir, VictoriaMetrics and Grafana Cloud:

```junos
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

This takes the place of an agent such as Grafana Alloy, which needs more memory
than the rest of the router together.

Prometheus can also collect, at `http://<address>:9100/metrics`. There is no
login, so select an address or filter it:

```junos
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
| `axion_routing_connection_up == 0` | An RPKI cache or BMP collector is gone |
| `increase(axion_service_restarts_total[1h]) > 0` | A service crashed |
