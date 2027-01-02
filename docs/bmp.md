# BMP

The BGP Monitoring Protocol (BMP, RFC 7854) reports BGP sessions and received routes to a
collector, such as OpenBMP or pmacct. Use it to record route changes, or to analyze the routes of
all neighbors in one place. All statements are in the
[reference](reference/configuration.md#routing-options).

## Configuration

```axion
system {
    host-name edge1;
}
routing-options {
    bmp {
        station collector1 {
            address 198.51.100.60;
            port 11019;
            monitor post-policy;
            buffer-limit 64;
        }
    }
}
```

| Statement | Default | Meaning |
|---|---|---|
| `address` | | Address or DNS name of the collector. The router resolves a name again every five minutes |
| `port` | 11019 | TCP port |
| `monitor` | `post-policy` | `post-policy` reports routes after the import policies, `pre-policy` as received. Both can be combined. `pre-policy` stores a copy of all received routes, which about doubles their memory usage |
| `buffer-limit` | 1024 | MiB to buffer for a slow collector before the connection is closed |
| `routing-instance` | default instance | Instance for the connection to the collector |
| `local-address` | | Source address of the connection |

Advertised routes (Adj-RIB-Out) cannot be reported, because BIRD does not support this.

## Routing instances

A collector receives the sessions of **all** [routing instances](vrf.md), regardless of its own
`routing-instance`. Assign a `route-distinguisher` to each instance, so that the collector can
distinguish them:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.10/24;
        }
    }
    eth1 {
        unit 100 {
            vlan-id 100;
            family inet {
                address 10.0.0.1/30;
            }
        }
        unit 200 {
            vlan-id 200;
            family inet {
                address 10.0.1.1/30;
            }
        }
    }
}
routing-options {
    router-id 192.0.2.10;
    autonomous-system 64496;
    bmp {
        station collector1 {
            address 192.0.2.60;
            routing-instance mgmt;
        }
    }
}
routing-instances {
    mgmt {
        interface eth0;
    }
    customer-a {
        interface eth1.100;
        route-distinguisher 64496:100;
    }
    customer-b {
        interface eth1.200;
        route-distinguisher 64496:200;
    }
}
```

* The value has the format `64496:100` or `192.0.2.10:100`, and must be unique. It is only used for
  BMP. The collector shows it as the peer distinguisher (peer type 1 of RFC 7854).
* Sessions of the default instance, and of instances without a `route-distinguisher`, have no
  distinguisher.
* Neighbors in two instances can have the same address. If their AS **and** router ID are also the
  same, the reports of BIRD cannot be told apart. Both are then reported without a distinguisher,
  and the log contains a warning.
* A change of a `route-distinguisher` restarts the connections to all collectors.

## Verification

`show bmp` lists the collectors, and `show bmp station collector1` shows the details of a
connection: both addresses, sent and queued data, failed attempts, the time of the next attempt,
and the reason for the last disconnection.

| State | Meaning |
|---|---|
| `connected` | The collector receives reports |
| `starting` | The collector has accepted the connection. Reports start within a few seconds |
| `connecting` | A connection attempt is in progress |
| `waiting` | Not connected. The next attempt follows after 5 seconds, later after up to a minute |
| `unresolved` | The name of the collector cannot be resolved yet |

* `clear bmp station collector1` reconnects immediately. The collector then receives all routes
  again. Other collectors are not affected.
* `closed by this router` means that the buffered data exceeded `buffer-limit`, or that BIRD was
  restarted.
* A restart of the management daemon, such as `request system service restart axion`, reconnects
  all collectors, and each receives all routes again. BGP is not affected.
