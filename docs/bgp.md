# BGP

BGP for IPv4 and IPv6, with external and internal sessions, route reflection, and dynamic
neighbors. All statements are in the reference, under
[protocols](reference/configuration.md#protocols) and
[routing-options](reference/configuration.md#routing-options). Related pages: [Routing
policy](policy.md), [Route lookup and path selection](routes.md), [RPKI origin
validation](rpki.md), and [Maintenance mode](maintenance-mode.md).

* [Minimal configuration](#minimal-configuration): one provider
* [Dual-homed edge router](#dual-homed-edge-router): two providers and a customer
* [Internal BGP and route reflection](#internal-bgp-and-route-reflection): several routers in an AS
* [Dynamic neighbors](#dynamic-neighbors): accept sessions from a prefix
* [Session options](#session-options): multihop, authentication, BFD, graceful restart
* [Prefix limits](#prefix-limits): protection from route leaks
* [Verification](#verification): sessions and their states
* [Routes of a neighbor](#routes-of-a-neighbor): received, rejected, advertised
* [Troubleshooting](#troubleshooting): common problems

Neighbors are configured in groups. Every option can be set for the group and overridden for a
neighbor.

**External sessions do not exchange routes without a policy** (RFC 8212). An established session
with 0 routes usually lacks `import` or `export`. Internal sessions accept all routes and advertise
routes from BGP without a policy.

## Minimal configuration

This router announces one prefix to a provider and accepts all routes from it. The policy
`ACCEPT-ALL` is only suitable for a first test. For production, use the filters of the [next
example](#dual-homed-edge-router):

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.2/30;
        }
    }
}
routing-options {
    router-id 192.0.2.2;
    autonomous-system 64496;
    static {
        203.0.113.0/24 {
            discard;
        }
    }
}
policy-options {
    policy-statement ACCEPT-ALL {
        term all {
            then accept;
        }
    }
    policy-statement OWN-PREFIX {
        term own {
            from {
                protocol static;
                route-filter 203.0.113.0/24;
            }
            then accept;
        }
    }
}
protocols {
    bgp {
        group provider {
            type external;
            import ACCEPT-ALL;
            export OWN-PREFIX;
            family inet {
                prefix-limit 1300000;
            }
            neighbor 192.0.2.1 {
                peer-as 64500;
            }
        }
    }
}
```

The static `discard` route is the origin of the announcement, and keeps it stable if the networks
behind it change. More specific routes inside the prefix still take precedence.

## Dual-homed edge router

AS 64496 has its own prefixes, two providers with full tables, and a customer with BGP. Replace the
AS numbers, addresses, and prefixes with yours.

```axion
system {
    host-name edge1;
}
interfaces {
    eth0 {
        description "Provider A";
        family inet {
            address 192.0.2.2/30;
        }
        family inet6 {
            address 2001:db8:a::2/64;
        }
    }
    eth1 {
        description "Provider B";
        family inet {
            address 192.0.2.6/30;
        }
        family inet6 {
            address 2001:db8:b::2/64;
        }
    }
    eth2 {
        description "Customer, AS 64511";
        family inet {
            address 192.0.2.9/30;
        }
        family inet6 {
            address 2001:db8:c::1/64;
        }
    }
    dum0 {
        description "Loopback";
        family inet {
            address 203.0.113.1/32;
        }
        family inet6 {
            address 2001:db8:ffff::1/128;
        }
    }
}
routing-options {
    router-id 203.0.113.1;
    autonomous-system 64496;
    static {
        203.0.113.0/24 {
            discard;
        }
        2001:db8:ffff::/48 {
            discard;
        }
    }
    forwarding-table {
        source-address [ 203.0.113.1 2001:db8:ffff::1 ];
    }
    rpki {
        server cache1 {
            address 192.0.2.53;
            port 3323;
        }
        server cache2 {
            address 192.0.2.54;
            port 3323;
        }
    }
}
policy-options {
    prefix-list OWN {
        prefix [ 203.0.113.0/24 2001:db8:ffff::/48 ];
    }
    prefix-list CUSTOMER-64511 {
        prefix [ 198.51.100.0/24 2001:db8:511::/48 ];
    }
    community CUSTOMER {
        members 64496:1:1;
    }
    community INTERNAL {
        members 64496:*:*;
    }
    policy-statement SANITIZE {
        description "Routes that no neighbor may send";
        term own {
            from {
                route-filter 203.0.113.0/24 {
                    match orlonger;
                }
                route-filter 2001:db8:ffff::/48 {
                    match orlonger;
                }
            }
            then reject;
        }
        term default-and-short {
            from {
                route-filter 0.0.0.0/0 {
                    upto 7;
                }
                route-filter ::/0 {
                    upto 2;
                }
            }
            then reject;
        }
        term special-ipv4 {
            from {
                route-filter 0.0.0.0/8 {
                    match orlonger;
                }
                route-filter 10.0.0.0/8 {
                    match orlonger;
                }
                route-filter 100.64.0.0/10 {
                    match orlonger;
                }
                route-filter 127.0.0.0/8 {
                    match orlonger;
                }
                route-filter 169.254.0.0/16 {
                    match orlonger;
                }
                route-filter 172.16.0.0/12 {
                    match orlonger;
                }
                route-filter 192.168.0.0/16 {
                    match orlonger;
                }
                route-filter 224.0.0.0/3 {
                    match orlonger;
                }
            }
            then reject;
        }
        term outside-global-ipv6 {
            from {
                route-filter ::/3 {
                    match orlonger;
                }
                route-filter 4000::/2 {
                    match orlonger;
                }
                route-filter 8000::/1 {
                    match orlonger;
                }
            }
            then reject;
        }
        term invalid {
            from rpki invalid;
            then reject;
        }
        term communities {
            then {
                community {
                    delete INTERNAL;
                }
            }
        }
    }
    policy-statement TRANSIT-IN {
        parameter pref {
            default 100;
        }
        term sanitize {
            then {
                apply SANITIZE;
            }
        }
        term length {
            from {
                route-filter 0.0.0.0/0 {
                    upto 24;
                }
                route-filter ::/0 {
                    upto 48;
                }
            }
            then {
                local-preference $pref;
                accept;
            }
        }
    }
    policy-statement CUSTOMER-IN {
        term sanitize {
            then {
                apply SANITIZE;
            }
        }
        term assigned {
            from {
                prefix-list CUSTOMER-$peer-as;
                origin-as $peer-as;
            }
            then {
                local-preference 300;
                community {
                    add CUSTOMER;
                }
                accept;
            }
        }
    }
    policy-statement TRANSIT-OUT {
        description "Own prefixes and those of customers";
        term own {
            from {
                protocol static;
                prefix-list OWN;
            }
            then accept;
        }
        term customers {
            from community CUSTOMER;
            then accept;
        }
    }
    policy-statement FULL-TABLE {
        term all {
            from protocol [ bgp static ];
            then accept;
        }
    }
}
protocols {
    bgp {
        group transit-ipv4 {
            type external;
            role customer;
            export TRANSIT-OUT;
            family inet {
                prefix-limit 1300000;
                advertise-limit 20;
            }
            neighbor 192.0.2.1 {
                description "Provider A, IPv4";
                peer-as 64500;
                import TRANSIT-IN(pref=120);
            }
            neighbor 192.0.2.5 {
                description "Provider B, IPv4";
                peer-as 64501;
                import TRANSIT-IN;
            }
        }
        group transit-ipv6 {
            type external;
            role customer;
            export TRANSIT-OUT;
            family inet6 {
                prefix-limit 400000;
                advertise-limit 20;
            }
            neighbor 2001:db8:a::1 {
                description "Provider A, IPv6";
                peer-as 64500;
                import TRANSIT-IN(pref=120);
            }
            neighbor 2001:db8:b::1 {
                description "Provider B, IPv6";
                peer-as 64501;
                import TRANSIT-IN;
            }
        }
        group customers-ipv4 {
            type external;
            role provider;
            import CUSTOMER-IN;
            export FULL-TABLE;
            family inet {
                prefix-limit 10;
            }
            neighbor 192.0.2.10 {
                description "Customer, IPv4";
                peer-as 64511;
            }
        }
        group customers-ipv6 {
            type external;
            role provider;
            import CUSTOMER-IN;
            export FULL-TABLE;
            family inet6 {
                prefix-limit 10;
            }
            neighbor 2001:db8:c::2 {
                description "Customer, IPv6";
                peer-as 64511;
            }
        }
    }
}
```

How it works:

* **Traffic out** prefers provider A, because its routes get the local preference 120. Provider B
  has 100 and takes over if provider A or its route fails. Routes of the customer have 300.
* **`SANITIZE`** rejects your own prefixes and their more specific routes, default and very short
  routes, addresses that are not used on the internet, and routes with an [invalid
  origin](rpki.md). It also removes communities of your own AS, so that no neighbor can mark its
  routes as customer routes. The import policies run it with `apply`. The list is a minimum: in
  production, also reject the documentation prefixes that this example uses, and the prefixes of
  exchanges that you are connected to.
* **`CUSTOMER-IN`** only accepts the prefixes that are registered for the customer.
  `CUSTOMER-$peer-as` selects the prefix list by the AS number of the neighbor, so the policy works
  for any number of customers, see [Parameters and variables](policy.md#parameters-and-variables).
* **`TRANSIT-OUT`** only advertises your own prefixes and customer routes. Routes from one provider
  are never advertised to the other.
* **`role`** lets both routers reject route leaks even if a policy is wrong (RFC 9234).
* **`advertise-limit`** closes the session if a mistake would advertise many more prefixes, such as
  the full table, to a provider.
* **`source-address`** selects the addresses that the router itself uses for connections to the
  internet.

`rpki` needs two caches that the router can reach, and additional memory, see
[RPKI](rpki.md#operational-notes). While no cache responds, no route is rejected as invalid.

To send a neighbor a default route, configure a static default route with `discard` or a next hop,
and accept it in the export policy. To discard the traffic to an address under attack at your
providers, see [DDoS mitigation](firewall.md#ddos-mitigation). To accept such requests from a
customer, see [Honor blackhole requests from a
neighbor](policy.md#honor-blackhole-requests-from-a-neighbor).

Verify the sessions, and what is advertised to a provider:

```
admin@edge1> show bgp
Neighbor          AS  State        For  IPv4  IPv6  Description
192.0.2.1      64500  Established  36s     2     -  Provider A, IPv4
192.0.2.5      64501  Established  37s     1     -  Provider B, IPv4
192.0.2.10     64511  Established  37s     1     -  Customer, IPv4
2001:db8:a::1  64500  Established  36s     -     1  Provider A, IPv6
2001:db8:b::1  64501  Established  36s     -     1  Provider B, IPv6
2001:db8:c::2  64511  Established  36s     -     1  Customer, IPv6
admin@edge1> show bgp neighbor 192.0.2.1 advertised-routes
  Prefix           Protocol  Next hop    Interface  Age  RPKI     AS path
* 198.51.100.0/24  BGP       192.0.2.10  eth2       37s  unknown  64511
* 203.0.113.0/24   static    discard     -          41s  -        -
```

## Internal BGP and route reflection

Internal neighbors do not pass on routes that they learned from each other. Either configure a
session between every pair of routers, or use a route reflector. This is the reflector, with two
edge routers as clients:

```axion
system {
    host-name rr1;
}
interfaces {
    eth0 {
        description "Core network";
        family inet {
            address 192.0.2.1/24;
        }
        family inet6 {
            address 2001:db8:1::1/64;
        }
    }
    dum0 {
        description "Loopback";
        family inet {
            address 10.255.0.1/32;
        }
        family inet6 {
            address 2001:db8:255::1/128;
        }
    }
}
routing-options {
    router-id 10.255.0.1;
    autonomous-system 64496;
    static {
        10.255.0.2/32 {
            next-hop 192.0.2.2;
        }
        10.255.0.3/32 {
            next-hop 192.0.2.3;
        }
        2001:db8:255::2/128 {
            next-hop 2001:db8:1::2;
        }
        2001:db8:255::3/128 {
            next-hop 2001:db8:1::3;
        }
    }
}
protocols {
    bgp {
        group clients {
            type internal;
            local-interface dum0;
            route-reflector-client;
            cluster-id 10.255.0.1;
            family inet;
            family inet6;
            neighbor 10.255.0.2 {
                description "edge1";
            }
            neighbor 10.255.0.3 {
                description "edge2";
            }
        }
    }
}
```

Each client has a session to the reflector. `next-hop-self` replaces the next hop of external
routes with the loopback address of the client:

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.2/24;
        }
        family inet6 {
            address 2001:db8:1::2/64;
        }
    }
    dum0 {
        family inet {
            address 10.255.0.2/32;
        }
        family inet6 {
            address 2001:db8:255::2/128;
        }
    }
}
routing-options {
    router-id 10.255.0.2;
    autonomous-system 64496;
    static {
        10.255.0.1/32 {
            next-hop 192.0.2.1;
        }
        10.255.0.3/32 {
            next-hop 192.0.2.3;
        }
        2001:db8:255::1/128 {
            next-hop 2001:db8:1::1;
        }
        2001:db8:255::3/128 {
            next-hop 2001:db8:1::3;
        }
    }
}
protocols {
    bgp {
        group reflector {
            type internal;
            local-interface dum0;
            next-hop-self;
            family inet;
            family inet6;
            neighbor 10.255.0.1 {
                description "rr1";
            }
        }
    }
}
```

**OSPF and IS-IS are not supported.** The loopback addresses of all routers must be reachable
through static routes, or through external BGP between directly connected routers. A route whose
next hop is not reachable has the type `unreachable` in `show route detail`.

To advertise static routes to internal neighbors, add an `export` policy that accepts them, and
routes from BGP. On another client, the reflected route shows the originator and the cluster:

```
admin@edge2> show bgp neighbor 10.255.0.1 routes detail
203.0.113.0/24, BGP
  State:             active
  Age:               21s
  Type:              unicast
  Next hop:          192.0.2.2 on eth0
  Preference:        100
  Received from:     10.255.0.1
  BGP next hop:      10.255.0.2
  Resolved via:      10.255.0.2
  Metric to it:      unknown
  AS path:           empty, from this AS
  Origin:            IGP
  Local preference:  100
  Originator ID:     10.255.0.2
  Cluster list:      10.255.0.1
```

## Dynamic neighbors

`listen-range` accepts sessions from any address in a prefix, for example from servers:

```axion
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
}
protocols {
    bgp {
        group servers {
            type external;
            import ALL;
            export ALL;
            listen-range 198.51.100.0/24 {
                peer-as 64510;
            }
            listen-range 2001:db8:10::/64;
        }
    }
}
```

* Without `peer-as`, the range accepts any external AS.
* The control plane protection allows BGP from the range as it does for a configured neighbor.
* A range is listed with the state `Passive` in `show bgp`.

## Session options

| Requirement | Statement |
|---|---|
| External session over several hops | `multihop 5`, with `local-address` or `local-interface` |
| Source address | `local-address 192.0.2.10`, or `local-interface dum0` for the static address of the matching family on that interface |
| TCP MD5 authentication | `authentication-key`. TCP-AO is not available, because the kernel is built without it |
| Link-local neighbor | `neighbor fe80::1%eth1;`, or `neighbor fe80::1 { interface eth1; }`. Several links can use the same address. If they use `authentication-key`, it must be the same on all of them |
| IPv4 routes over an IPv6 session | `family inet { extended-next-hop; }` (RFC 8950), also with link-local neighbors |
| Protection from distant attackers | `ttl-security`, at both ends (GTSM) |
| Hold time | `hold-time 90` |
| Failure detection in less than a second | `bfd`, every 300 ms and with a multiplier of 3 by default. `bfd-interval` and `bfd-multiplier` change this |
| Keep forwarding during a restart of BGP | `graceful-restart enable`. The default `helper` only supports the neighbor |
| Keep routes of a failed neighbor as a last resort | `long-lived-graceful-restart-time 86400` (RFC 9494) |
| Different local AS | `local-as 64499` |
| Own AS in received paths | `allow-own-as 1` |
| Remove private AS numbers | `remove-private-as` |
| Several paths per prefix | `family inet { add-path receive; }`, or `send`, `both` |
| Share traffic between equal paths | `routing-options forwarding-table multipath 4` |
| Keep the received next hop | `next-hop-unchanged` |
| Wait for the neighbor to connect | `passive` |
| Route leak prevention | `role`, and `role-strict` to refuse neighbors without a matching role (RFC 9234) |
| Exchange route server | `route-server-client` |

## Prefix limits

Limits are configured per address family:

| Statement | Limits |
|---|---|
| `prefix-limit` | Prefixes that the import policy accepts |
| `receive-limit` | All received prefixes, including rejected ones. Use it with `keep-received`, because rejected routes then use memory |
| `advertise-limit` | Prefixes that this router advertises. The session closes before more are sent |
| `prefix-limit-action` | `disable` (default), `restart`, `block`, or `warn` |

Set a `prefix-limit` for every external neighbor, somewhat above the expected number. It prevents a
single neighbor from [exhausting the memory](memory.md#memory-protection). A session that exceeded
its limit has the state `Down`. `show bgp neighbor` contains the error `Route limit exceeded`. If
the larger number of routes is expected, increase the limit: the session starts again with the
commit. Otherwise, contact the neighbor. Once the cause is fixed, `clear bgp neighbor 192.0.2.1`
starts the session again.

## Verification

| Command | Output |
|---|---|
| `show bgp` | All sessions, with the number of accepted routes |
| `show bgp summary` | The same, with totals |
| `show bgp neighbor 192.0.2.1` | Timers, capabilities, and route counters of one session |
| `show bgp neighbor 192.0.2.1 detail` | In addition: capabilities of both ends, limits, and the processing of updates |
| `monitor bgp` | Live view of sessions and update rates |

```
admin@edge1> show bgp neighbor 192.0.2.1
192.0.2.1, AS 64500
  State:            Established for 36s
  Description:      Provider A, IPv4
  Instance:         default
  Local address:    192.0.2.2
  Local AS:         64496
  Router ID:        192.0.2.1
  Session:          external AS4
  Hold timer:       185.110/240
  Keepalive timer:  41.148/80
  Capabilities:     Multiprotocol, Route refresh, Graceful restart, 4-octet AS numbers, Enhanced refresh, Long-lived graceful restart, Role
  Family  Accepted  Rejected  Active  Advertised      Limit  Updates in  Withdraws in  Updates out  Withdraws out
  inet           2         3       2           2  1,300,000           9             0            2              0
```

The columns `IPv4` and `IPv6` of `show bgp` count the routes that the import policy accepted. The
number of rejected and advertised routes is in `show bgp neighbor`.

| State | Meaning |
|---|---|
| `Established` | The session is up |
| `Passive` | Waits for the neighbor to connect, such as a `listen-range` |
| `Disabled` | Disabled by `disable`, by [maintenance mode](maintenance-mode.md), or by [memory protection](memory.md#memory-protection) |
| `Down` | Stopped by the router because of an error, such as an exceeded `prefix-limit`. `show bgp neighbor` contains the error |
| `Idle`, `Connect`, `Active`, `OpenSent`, `OpenConfirm` | Standard BGP states while the session is being established |

In JSON and the API, `state` is `Down` for disabled sessions as well, and `disabled` distinguishes
them.

To monitor the sessions of all routers over time, use the [Grafana dashboards for
peering](grafana.md#peering) and their [alerts](grafana.md#alerts). For your own queries, see [BGP
metrics](monitoring.md#bgp-metrics).

## Routes of a neighbor

```
show bgp neighbor 192.0.2.1 routes                accepted routes, after the import policy
show bgp neighbor 192.0.2.1 routes active         only those that are the best path
show bgp neighbor 192.0.2.1 received-routes       as received, requires keep-received
show bgp neighbor 192.0.2.1 advertised-routes     routes that are sent to the neighbor
show route filtered neighbor 192.0.2.1            rejected routes, requires keep-received
clear bgp neighbor 192.0.2.1 soft                 exchange the routes again
```

All of these except `clear` accept an address or prefix, `detail`, and the [route
filters](routes.md#filter-routes). `show route neighbor 192.0.2.1` is the same as the first
command.

`received-routes` contains all routes of the neighbor with their original attributes. Compare it
with `routes` to see the effect of your import policy.

`keep-received`, on a group or neighbor, stores the routes as received. It is disabled by default,
because these routes use as much memory as accepted ones. `prefix-limit` does not count them, so
also set a [`receive-limit`](#prefix-limits).

## Troubleshooting

| Symptom | Check |
|---|---|
| The session does not establish | `ping` the neighbor. `show bgp neighbor` contains the last error, and `show log source bird match 192.0.2.1` the history |
| No connection attempts arrive | `monitor traffic eth0 filter "tcp port 179"`. An `input` filter must accept BGP from the neighbor |
| The session is established with 0 routes | `import` and `export` policies. External sessions require both |
| The session resets repeatedly | The last error, and the prefix limits |
| A route is missing | `show route filtered neighbor 192.0.2.1`, with `keep-received` configured |
| A route is present but not active | [Best path selection](routes.md#best-path-selection) |
| A route is not advertised | `show bgp neighbor 192.0.2.1 advertised-routes`, and the export policy. Static routes need `from protocol static` |
| The state is `Disabled` without a statement | `show maintenance`, and `show system memory` |
