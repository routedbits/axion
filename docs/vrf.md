# Routing instances

A routing instance (VRF) has its own interfaces, routing tables, static routes
and BGP sessions. The same addresses may exist in several instances.
All statements are in the reference, under [routing-instances](reference/configuration.md#routing-instances)
and [system](reference/configuration.md#system).

No instance is needed for a normal router. Everything, including management, is
in the *default instance* unless you say otherwise, which is what you want on a
VM with a single interface.

```axion
interfaces {
    eth1 {
        family inet {
            address 10.1.0.1/24;
        }
        family inet6 {
            address 2001:db8:a::1/64;
        }
    }
}
routing-options {
    router-id 192.0.2.1;
    autonomous-system 64496;
}
policy-options {
    policy-statement ALL {
        term all {
            then accept;
        }
    }
    policy-statement SHARED {
        term service {
            from {
                route-filter 198.51.100.0/24;
            }
            then accept;
        }
    }
}
routing-instances {
    customer-a {
        description "Private network of customer A";
        interface eth1;
        routing-options {
            static {
                10.2.0.0/16 {
                    next-hop 10.1.0.2;
                }
            }
        }
        protocols {
            bgp {
                group ce {
                    type external;
                    peer-as 65010;
                    import ALL;
                    export ALL;
                    neighbor 10.1.0.2;
                    neighbor 2001:db8:a::2;
                }
            }
        }
        import-from default {
            policy SHARED;
        }
    }
}
```

* A name has up to 11 letters, digits and `-`, with a letter first. Capital letters count, but
  two names cannot differ in them only.
* An interface belongs to one instance. Moving it interrupts its traffic.
* `router-id` and `autonomous-system` are taken from the global
  `routing-options` unless the instance has its own.
* `import-from` copies routes that a policy selects from another instance, or
  from `default`. The way back needs routes too.
* Commands take `instance customer-a`: `show route`, `show bgp`, `ping`,
  `traceroute`, `mtr`, `clear bgp neighbor`. `show instances` gives an overview.
* DHCP and `autoconf` put their routes into the instance of the interface.
* Firewall filters are global. Match `from interface eth1` to tell instances
  apart.

## Management

SSH, the API and metrics accept connections in the default instance only. The
connections that the router makes (DNS, image downloads, certificates) use
it too. `management-instance` moves all of this into another instance:

```axion
interfaces {
    eth0 {
        description "Management";
        family inet {
            address 192.0.2.10/24;
        }
    }
}
routing-instances {
    mgmt {
        interface eth0;
        routing-options {
            static {
                0.0.0.0/0 {
                    next-hop 192.0.2.1;
                }
            }
        }
    }
}
system {
    name-server 9.9.9.9;
    management-instance mgmt;
}
```

Connections to servers that you configure do not follow `management-instance`.
Each names its own `routing-instance`. Without that statement, or with
`routing-instance default`, it uses the default instance:

```axion
interfaces {
    eth0 {
        family inet {
            dhcp;
        }
    }
}
routing-instances {
    mgmt {
        interface eth0;
    }
}
system {
    management-instance mgmt;
}
routing-options {
    router-id 192.0.2.10;
    autonomous-system 65000;
    rpki {
        server cache {
            address 198.51.100.61;
            routing-instance default;
        }
    }
    bmp {
        station collector1 {
            address 198.51.100.60;
            routing-instance mgmt;
        }
    }
}
telemetry {
    logging {
        syslog central {
            address 198.51.100.62;
            routing-instance mgmt;
        }
    }
}
```

This holds for BMP stations, RPKI servers, syslog, Loki, remote write and
backups to git. Names
of servers are looked up with the `name-server` of the router, through the
management instance.

Moving the interface you are connected through cuts the connection for a
moment. Use `commit confirmed 3`, connect again, and `commit`.
