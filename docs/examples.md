# Configuration examples

Complete configurations for common roles of a router. Each one can be loaded with `load replace`
after you replace addresses, AS numbers, keys, and passwords. More examples are on the page of each
feature.

* [Office router with two providers](#office-router-with-two-providers): NAT, firewall, failover, IPv6
* [Dual-homed edge router](#dual-homed-edge-router): BGP with two providers
* [Route reflector](#route-reflector): internal BGP
* [Provider edge with customer VRFs](#provider-edge-with-customer-vrfs): overlapping addresses, separate management
* [Redundant gateways](#redundant-gateways): VRRP
* [Upgrade of a redundant pair](#upgrade-of-a-redundant-pair): drain, upgrade, verify

## Office router with two providers

An office with a private IPv4 network and a public IPv6 prefix:

* `eth0` leads to the primary provider, `eth1` to the backup provider, and `eth2` to the office
  network.
* The default route uses the primary provider while its gateway answers pings. Otherwise, the
  backup takes over.
* Source NAT translates outgoing IPv4 connections to the address of the interface in use. Ports 80
  and 443 are forwarded to a server at 10.0.0.80.
* A stateful firewall allows outgoing connections, and incoming ones only to this server. SSH to
  the router is allowed from the office only.
* Hosts configure IPv6 addresses from router advertisements. The router has no DHCP server for
  IPv4. Use a server in the office network, or [DHCP relay](dhcp-relay.md).

```axion
system {
    host-name office;
    name-server [ 192.0.2.53 2001:db8::53 ];
    login {
        user admin {
            class super-user;
            authentication {
                plain-text-password "correct horse battery";
            }
        }
    }
    services {
        ssh {
            enable;
            allow-passwords;
        }
    }
}
interfaces {
    eth0 {
        description "Primary provider";
        family inet {
            address 192.0.2.2/30;
        }
        family inet6 {
            address 2001:db8:a::2/64;
        }
    }
    eth1 {
        description "Backup provider";
        family inet {
            address 198.51.100.2/30;
        }
    }
    eth2 {
        description "Office network";
        family inet {
            address 10.0.0.1/24;
        }
        family inet6 {
            address 2001:db8:10::1/64;
        }
    }
}
protocols {
    router-advertisement {
        interface eth2 {
            name-server 2001:db8::53;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 192.0.2.1;
            check {
                enable;
            }
            backup 1 {
                next-hop 198.51.100.1;
            }
        }
        ::/0 {
            next-hop 2001:db8:a::1;
        }
    }
}
nat {
    source {
        rule PRIMARY {
            from {
                out-interface eth0;
                source-address 10.0.0.0/24;
            }
            then masquerade;
        }
        rule BACKUP {
            from {
                out-interface eth1;
                source-address 10.0.0.0/24;
            }
            then masquerade;
        }
    }
    destination {
        rule WEB {
            from {
                interface [ eth0 eth1 ];
                protocol tcp;
                destination-port [ 80 443 ];
            }
            then address 10.0.0.80;
        }
    }
}
firewall {
    input TO-ROUTER;
    forward INTERNET;
    filter TO-ROUTER {
        term established {
            from state [ established related ];
            then accept;
        }
        term icmp {
            from protocol [ icmp icmpv6 ];
            then accept;
        }
        term ssh {
            from {
                interface eth2;
                protocol tcp;
                destination-port 22;
            }
            then accept;
        }
        term rest {
            then discard;
        }
    }
    filter INTERNET {
        term established {
            from state [ established related ];
            then accept;
        }
        term outbound {
            from interface eth2;
            then accept;
        }
        term web-server {
            from {
                destination-address 10.0.0.80/32;
                protocol tcp;
                destination-port [ 80 443 ];
            }
            then accept;
        }
        term icmpv6 {
            from protocol icmpv6;
            then accept;
        }
        term rest {
            then discard;
        }
    }
}
```

Verify the gateway check and the routes. The active route is marked with `*`:

```
admin@office> show route checks
Address    Interface  State    For  Last answer  Lost  Sent
192.0.2.1  -          answers  17s      0.08 ms     0    18
admin@office> show route
  Prefix           Protocol  Next hop      Interface  Age  AS path
* 0.0.0.0/0        static    192.0.2.1     eth0       17s  -
  0.0.0.0/0        static    198.51.100.1  eth1       17s  -
* 10.0.0.0/24      device    direct        eth2       17s  -
* 192.0.2.0/30     device    direct        eth0       17s  -
* 198.51.100.0/30  device    direct        eth1       17s  -
```

After the gateway of the primary provider stops answering:

```
admin@office> show route checks
Address    Interface  State      For  Last answer  Lost  Sent
192.0.2.1  -          no answer  2s       0.08 ms     5    24
admin@office> show route 0.0.0.0/0
  Prefix     Protocol  Next hop      Interface  Age  AS path
* 0.0.0.0/0  static    198.51.100.1  eth1       25s  -
  0.0.0.0/0  static    192.0.2.1     eth0       3s   -
```

`show nat translations` lists active connections, and `show firewall` the packets that each term
has matched.

To adapt the example:

* **Providers with DHCP:** replace the address with `dhcp`, and add `autoconf` for IPv6, see
  [Dynamic addresses](addresses.md#dynamic-addresses). The learned default routes need no static
  route. With DHCPv6, also accept UDP from port 547 to port 546 in `TO-ROUTER`.
* **Priorities on a slow line:** add [QoS](qos.md#internet-connection-with-voice-and-backups).
* **Other sites:** add a [WireGuard tunnel](tunnels.md#wireguard). Accept its `listen-port` over
  UDP in `TO-ROUTER`.

Connections through a changed provider do not survive, because their source address changes. IPv6
has no backup in this example: the prefix belongs to the primary provider.

## Dual-homed edge router

An AS with its own prefixes, two providers with full tables, and a customer with BGP. The
configuration is on the page [BGP](bgp.md#dual-homed-edge-router), with an explanation of the
policies. Add:

* [RPKI origin validation](rpki.md)
* [Filters for management access](firewall.md#firewall-filters) and [source address
  validation](firewall.md#source-address-validation) toward customers
* [Logs and metrics](monitoring.md), with [alerts](grafana.md#alerts) for sessions that go down

Size the memory for [full tables](memory.md).

## Route reflector

The configuration of a route reflector and its clients, with loopback addresses and static routes
between them, is in [Internal BGP and route reflection](bgp.md#internal-bgp-and-route-reflection).

## Provider edge with customer VRFs

Two customers are connected through VLANs of one trunk, and use the same private network. Customer
A announces its routes with BGP, customer B has a static route. Both have access to a shared
service network in the default instance. The router is managed through an instance of its own:

```axion
system {
    host-name pe1;
    management-instance mgmt;
    login {
        user admin {
            class super-user;
            authentication {
                plain-text-password "correct horse battery";
            }
        }
    }
    services {
        ssh {
            enable;
            allow-passwords;
        }
    }
}
interfaces {
    eth0 {
        description "Management";
        family inet {
            address 192.0.2.10/24;
        }
    }
    eth1 {
        description "Customer trunk";
        unit 100 {
            description "Customer A";
            vlan-id 100;
            shaping-rate 100m;
            family inet {
                address 10.0.0.1/30;
            }
            family inet6 {
                address 2001:db8:a::1/64;
            }
        }
        unit 200 {
            description "Customer B";
            vlan-id 200;
            shaping-rate 50m;
            family inet {
                address 10.0.0.1/30;
            }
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
    router-id 198.51.100.1;
    autonomous-system 64496;
}
policy-options {
    policy-statement CUSTOMER-A-IN {
        term private {
            from {
                route-filter 10.1.0.0/16 {
                    upto 24;
                }
                route-filter 2001:db8:a100::/40 {
                    upto 48;
                }
            }
            then accept;
        }
    }
    policy-statement CUSTOMER-OUT {
        term services {
            from {
                route-filter 198.51.100.0/24;
            }
            then accept;
        }
    }
    policy-statement SERVICES {
        term services {
            from {
                route-filter 198.51.100.0/24;
            }
            then accept;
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
    customer-a {
        interface eth1.100;
        protocols {
            bgp {
                group ce {
                    type external;
                    peer-as 64510;
                    import CUSTOMER-A-IN;
                    export CUSTOMER-OUT;
                    family inet {
                        prefix-limit 100;
                    }
                    family inet6 {
                        prefix-limit 100;
                    }
                    neighbor 10.0.0.2;
                    neighbor 2001:db8:a::2;
                }
            }
        }
        import-from default {
            policy SERVICES;
        }
    }
    customer-b {
        interface eth1.200;
        routing-options {
            static {
                10.1.0.0/16 {
                    next-hop 10.0.0.2;
                }
            }
        }
        import-from default {
            policy SERVICES;
        }
    }
}
```

* Both customers use 10.0.0.0/30 and 10.1.0.0/16 without a conflict, because each instance has its
  own routing table.
* `import-from` only covers the direction from the customers to the services. The default instance
  needs a route back. It can import the routes of only one of these customers, because their
  prefixes overlap. In practice, assign unique addresses to hosts that use shared services.
* `show instances` lists the instances with their sessions and number of routes. Diagnostic
  commands take `instance customer-a`, such as `ping 10.0.0.2 instance customer-a`.
* If you move the interface that carries your own session into `mgmt`, use `commit confirmed`.

See [Routing instances](vrf.md) for details.

## Redundant gateways

Two routers provide one gateway address to hosts with [VRRP](vrrp.md). The page has the
configuration of both routers, with tracking of the uplink and of the default route.

## Upgrade of a redundant pair

Upgrade two routers one after the other while the other one carries the traffic. This requires a
second path for all traffic: BGP sessions on both routers, or [VRRP](vrrp.md) for hosts with a
static gateway.

1. On both routers, check that all sessions are established and that nothing is in maintenance:

```
show bgp summary
show vrrp
show maintenance
```

2. From your computer, install the image on the first router, and restart it with `drain`:

```sh
ssh admin@edge1 'request system software add -' < axion-1.5.0.img &&
ssh admin@edge1 'request system reboot drain text "version 1.5.0"'
```

3. The router moves its traffic away, closes its sessions, restarts, and returns to service when
   its routes are back. Follow the progress with `show maintenance`. It prints `None.` when the
   router is back in service.
4. Verify the version and the sessions:

```
show system version
show system software
show bgp summary
```

5. Repeat steps 2 to 4 on the second router.

If the new version has a problem, return to the previous one the same way:

```
request system software rollback
request system reboot drain
```

See [Upgrade with drain](upgrade.md#upgrade-with-drain) and [Maintenance mode](maintenance-mode.md)
for the exact conditions and timeouts.
