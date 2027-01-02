# BMP

Reports sessions and routes to a collector (RFC 7854), such as OpenBMP or pmacct:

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

* `post-policy` reports routes after import policies. `pre-policy` reports them
  as received; the router then keeps a copy of all of them, which takes about as
  much memory again. Both can be combined.
* Reports about advertised routes (Adj-RIB-Out) are not possible with BIRD.
* The connection uses the default instance. `routing-instance mgmt` on the
  station selects [another one](vrf.md#management). This is only about the
  connection: a station hears about the BGP sessions of **all** instances, wherever it is.
* `route-distinguisher` tells stations [which instance](#routing-instances) a session is in.
* `address` can be a DNS name, [as with RPKI](rpki.md).
* `show bmp` lists the stations and the state of their connections:

| State | Meaning |
|---|---|
| `unresolved` | The name of the station is not known in DNS yet |
| `connecting` | An attempt is going on |
| `waiting` | There is no connection. The next attempt follows after 5 seconds, and later after up to a minute |
| `starting` | The station has answered, reports begin within a few seconds |
| `connected` | The station gets reports |

* `show bmp station collector1` tells more: both ends of the connection, what was sent, what
  waits for a slow station, how many attempts have failed, when the next one follows, and why
  the last connection ended.
* `closed by this router` appears if more data than `buffer-limit` was waiting for the station, or
  if BIRD was started again.
* `clear bmp station collector1` closes the connection and connects again at once. The station
  then gets all routes again. Others keep their connections.
* If the management daemon starts again, such as with `request system service restart axion`,
  all stations are connected anew and get all routes again. BGP is not affected.

## Routing instances

A [BMP station](#bmp) hears about the BGP sessions of all instances, and can itself
be in any of them. Give each instance a `route-distinguisher`, so that the station knows
which one a session and its routes belong to:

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
    autonomous-system 65000;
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
        route-distinguisher 65000:100;
    }
    customer-b {
        interface eth1.200;
        route-distinguisher 65000:200;
    }
}
```

* It is a number like `65000:100` or `192.0.2.10:100`, different in each instance. It is
  used for BMP only, and is what the collector shows: peer type 1 and the peer distinguisher
  of RFC 7854.
* Sessions of the default instance, and of instances without one, have no label.
* Neighbors in two instances may have the same address. Only if their AS **and** router ID
  are the same too, BIRD's reports cannot be told apart. Both then have no label, and the log
  has a warning.
* A change of a distinguisher starts the connections to all stations again.
