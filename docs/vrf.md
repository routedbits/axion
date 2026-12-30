# Routing instances

A routing instance (VRF) has its own interfaces, routing tables, static routes
and BGP sessions. The same addresses may exist in several instances.

No instance is needed for a normal router. Everything, including management, is
in the *default instance* unless you say otherwise, which is what you want on a
VM with a single interface.

```junos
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

* An interface belongs to one instance. Moving it interrupts its traffic.
* `router-id` and `autonomous-system` are taken from the global
  `routing-options` unless the instance has its own.
* `import-from` copies routes that a policy selects from another instance, or
  from `default`. The way back needs routes too.
* Commands take `instance customer-a`: `show route`, `show bgp`, `ping`,
  `traceroute`, `mtr`, `clear bgp`. `show instances` gives an overview.
* DHCP and `autoconf` put their routes into the instance of the interface.
* Firewall filters are global. Match `from interface eth1` to tell instances
  apart.

## Management

SSH, the API and metrics accept connections in every instance. Limit them with
`listen-address` or a [filter](firewall.md) if that is not what you want.

Connections that the router makes (DNS, image downloads, logs, metrics, BMP)
use the default instance. With a separate network for management:

```junos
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

Moving the interface you are connected through cuts the connection for a
moment. Use `commit confirmed 3`, connect again, and `commit`.
