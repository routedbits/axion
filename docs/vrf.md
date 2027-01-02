# Routing instances

A routing instance (VRF) has its own interfaces, routing tables, static routes, and BGP sessions.
Several instances can use the same addresses. Typical uses are customer networks and a separate
management network. All statements are in the reference, under
[routing-instances](reference/configuration.md#routing-instances) and
[system](reference/configuration.md#system).

* [Customer VRF](#customer-vrf): interfaces, BGP, route import
* [Management instance](#management-instance): SSH, API, and connections of the router
* [Commands](#commands): diagnostics in an instance
* [Limitations and notes](#limitations-and-notes): names, filters, restarts

Everything that is not assigned to an instance belongs to the *default instance*, including
management. A router without VRFs needs no configuration on this page.

## Customer VRF

The instance `customer-a` has one interface, a static route, BGP with the customer, and access to
the service network in the instance `services`:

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
    eth2 {
        description "Shared services";
        family inet {
            address 198.51.100.1/24;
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
    policy-statement CUSTOMER-A {
        term networks {
            from {
                route-filter 10.1.0.0/24;
                route-filter 10.2.0.0/16;
            }
            then accept;
        }
    }
}
routing-instances {
    services {
        interface eth2;
        import-from customer-a {
            policy CUSTOMER-A;
        }
    }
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
                    peer-as 64510;
                    import ALL;
                    export ALL;
                    family inet {
                        prefix-limit 100;
                    }
                    family inet6 {
                        prefix-limit 100;
                    }
                    neighbor 10.1.0.2;
                    neighbor 2001:db8:a::2;
                }
            }
        }
        import-from services {
            policy SHARED;
        }
    }
}
```

* `router-id` and `autonomous-system` are inherited from the global `routing-options`, unless the
  instance has its own.
* `import-from` copies the routes that a policy accepts from another instance. Both instances need
  it: one for the packets, and the other for the replies.
* `import-from default` copies routes from the default instance. The default instance itself cannot
  import routes. Use an instance such as `services` for networks that several customers reach.
* DHCP and `autoconf` add their routes to the instance of the interface.
* For BMP, assign a [`route-distinguisher`](bmp.md#routing-instances).

An example with two customers and overlapping addresses is in [Provider edge with customer
VRFs](examples.md#provider-edge-with-customer-vrfs).

## Management instance

By default, SSH, the API, and the metrics endpoint accept connections in the default instance, and
the router uses it for its own connections, such as DNS, image downloads, and ACME.
`management-instance` moves all of this to another instance:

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
    name-server 192.0.2.53;
    management-instance mgmt;
}
```

If you are connected through the interface that you move, use `commit confirmed 3`. The connection
is interrupted briefly. Connect again, and `commit`.

### Connections to configured servers

Connections to servers that you configure do not follow `management-instance`. Each has its own
`routing-instance`. Without this statement, or with `routing-instance default`, it uses the default
instance:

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
    autonomous-system 64496;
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

This applies to BMP stations, RPKI servers, syslog, Loki, remote write, and backups to git. Names
of servers are resolved by the `name-server` of the router, through the management instance.

## Commands

`show instances` lists all instances with their established and configured BGP sessions. On a
router without instances, it only lists `default`:

```
admin@edge1> show instances
Instance  BGP  IPv4 routes  IPv6 routes  Interfaces
default   6/6            9            7  eth0 eth1 eth2 dum0
```

Add `instance <name>` to diagnostic commands:

```
show route instance customer-a
show bgp instance customer-a
ping 10.1.0.2 instance customer-a
traceroute 10.2.0.1 instance customer-a
clear bgp neighbor 10.1.0.2 instance customer-a
```

## Limitations and notes

* A name has up to 11 letters, digits, and `-`, and starts with a letter. Names are case-sensitive,
  but two names cannot differ only in case.
* An interface belongs to one instance. Moving it interrupts its traffic.
* Renaming an instance [restarts its sessions](configuration-management.md#rename-and-copy).
* Firewall filters are global. Use `from interface eth1` to match the traffic of an instance.
* NAT does not connect instances, see [NAT](nat.md#routing-instances).
* Containers require the kernel module `vrf` on the host, see
  [Containers](containers.md#kernel-modules).
