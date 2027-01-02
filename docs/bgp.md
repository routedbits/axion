# BGP

Neighbors live in groups. Everything can be set on the group and overridden on
the neighbor. All statements are in the
reference, under [protocols](reference/configuration.md#protocols) and
[routing-options](reference/configuration.md#routing-options).

* [A hobby ASN](#a-hobby-asn): a complete configuration, with notes
* [Common options](#common-options): of groups and neighbors
* [Many neighbors from a range](#many-neighbors-from-a-range): without listing them
* [Internal BGP and route reflection](#internal-bgp-and-route-reflection): inside of a network
* [Maintenance](#maintenance): take a session down without loss
* [The routes of a neighbor](#the-routes-of-a-neighbor): received, filtered, advertised
* [RPKI](#rpki): drop what others may not announce
* [BMP](#bmp): report sessions and routes to a collector
* [Displays](#displays): find routes, and why one is not active

**External sessions exchange nothing without a policy** (RFC 8212). A session
that is up with 0 routes usually lacks `import` or `export`. Internal sessions
accept everything and pass on BGP routes.

## A hobby ASN

Two transits with full tables, an exchange, one downstream. Replace AS 64496
and the prefixes with yours.

```axion
interfaces {
    eth0 {
        family inet {
            address 192.0.2.10/24;
        }
        family inet6 {
            address 2001:db8:1::10/64;
        }
    }
    dum0 {
        description "Address in our own prefix";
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
        /* The prefixes to announce. More specific routes still win. */
        203.0.113.0/24 {
            discard;
        }
        2001:db8:ffff::/48 {
            discard;
        }
    }
    forwarding-table {
        /* The router itself talks to the internet with these addresses. */
        source-address [ 203.0.113.1 2001:db8:ffff::1 ];
    }
    rpki {
        server cache1 {
            address 198.51.100.53;
            port 3323;
        }
    }
}
policy-options {
    prefix-list OURS {
        prefix [ 203.0.113.0/24 2001:db8:ffff::/48 ];
    }
    prefix-list BOGONS {
        prefix [ 0.0.0.0/0 ::/0 ];
    }
    prefix-list CUSTOMER-64511 {
        prefix 198.18.7.0/24;
    }
    community FROM-CUSTOMER {
        members 64496:1:1;
    }
    community OUR-MARKS {
        members 64496:*:*;
    }
    policy-statement CLEAN {
        description "What we never want, from anybody";
        term default {
            from prefix-list BOGONS;
            then reject;
        }
        term ours {
            from prefix-list OURS;
            then reject;
        }
        term private {
            from {
                route-filter 10.0.0.0/8 {
                    match orlonger;
                }
                route-filter 172.16.0.0/12 {
                    match orlonger;
                }
                route-filter 192.168.0.0/16 {
                    match orlonger;
                }
                route-filter 100.64.0.0/10 {
                    match orlonger;
                }
                route-filter fc00::/7 {
                    match orlonger;
                }
            }
            then reject;
        }
        term invalid {
            from rpki invalid;
            then reject;
        }
        term marks {
            then {
                community {
                    delete OUR-MARKS;
                }
            }
        }
    }
    policy-statement TRANSIT-IN {
        parameter pref {
            default 100;
        }
        term clean {
            then {
                apply CLEAN;
            }
        }
        term sizes {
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
        term clean {
            then {
                apply CLEAN;
            }
        }
        term known {
            from {
                prefix-list CUSTOMER-$peer-as;
                origin-as $peer-as;
            }
            then {
                local-preference 300;
                community {
                    add FROM-CUSTOMER;
                }
                accept;
            }
        }
    }
    policy-statement ANNOUNCE {
        description "Our prefixes and those of customers, to everybody";
        term ours {
            from {
                protocol static;
                prefix-list OURS;
            }
            then accept;
        }
        term customers {
            from community FROM-CUSTOMER;
            then accept;
        }
    }
    policy-statement EVERYTHING {
        term bgp {
            from protocol [ bgp static ];
            then accept;
        }
    }
}
protocols {
    bgp {
        group transit {
            type external;
            role customer;
            export ANNOUNCE;
            hold-time 90;
            family inet {
                prefix-limit 1300000;
                advertise-limit 20;
            }
            family inet6 {
                prefix-limit 400000;
                advertise-limit 20;
            }
            neighbor 192.0.2.1 {
                description "Provider A";
                peer-as 64500;
                import TRANSIT-IN(pref=120);
                authentication-key s3cret;
            }
            neighbor 2001:db8:2::1 {
                description "Provider B, tunnel far away";
                peer-as 64501;
                multihop 5;
                local-interface dum0;
                import TRANSIT-IN;
            }
        }
        group customers {
            type external;
            role provider;
            import CUSTOMER-IN;
            export EVERYTHING;
            family inet {
                prefix-limit 10;
            }
            neighbor 192.0.2.77 {
                peer-as 64511;
            }
        }
    }
}
```

Points worth knowing:

* `role` makes routers refuse leaks even if a policy is wrong (RFC 9234).
* `advertise-limit` is a safety net: if a mistake would announce the full table
  to a transit, the session closes instead.
* `CUSTOMER-$peer-as` picks the prefix list of each customer; see
  [Route policy](policy.md).
* The static `discard` routes keep the announcement stable whatever happens to
  the networks behind it.
* To send a neighbor a default route, configure a static default with `discard`
  or a next hop, and accept it in the export policy.

## Common options

| To | Use |
|---|---|
| Peer over several hops (eBGP) | `multihop 5`, and `local-address` or `local-interface` |
| Set the source address | `local-address 192.0.2.10`, or `local-interface dum0` for the static address of the right family on that interface |
| Use a TCP MD5 password | `authentication-key` |
| Peer over link-local addresses | `neighbor fe80::1%eth1;`, so each link can have the same address (with the same `authentication-key`, if any). `neighbor fe80::1 { interface eth1; }` is the same. With `family inet { extended-next-hop; }` the session carries IPv4 as well |
| Protect against distant attackers | `ttl-security`, on both sides |
| Exchange IPv4 over an IPv6 session | `family inet { extended-next-hop; }` |
| Detect failures in less than a second | `bfd` |
| Survive restarts of a side | `graceful-restart enable`, `long-lived-graceful-restart-time 86400` |
| Use another own AS | `local-as 64999` |
| Accept the own AS in the path | `allow-own-as 1` |
| Hide private AS numbers | `remove-private-as` |
| Receive several paths | `family inet { add-path receive; }` |
| Keep the next hop | `next-hop-unchanged` |
| Wait for the other side | `passive` |

TCP-AO is not available: the kernel of Alpine is built without it.

## Many neighbors from a range

```axion
routing-options {
    router-id 10.0.0.1;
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
            listen-range 10.1.0.0/16 {
                peer-as 65010;
            }
            listen-range 2001:db8:10::/64;
        }
    }
}
```

Without a `peer-as`, any external AS is accepted. The firewall opens for the
range as it does for a configured neighbor.

## Internal BGP and route reflection

```axion
interfaces {
    dum0 {
        family inet {
            address 10.255.0.1/32;
        }
    }
}
routing-options {
    router-id 10.255.0.1;
    autonomous-system 64496;
    static {
        10.255.0.0/24 {
            next-hop 10.0.0.2;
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
            next-hop-self;
            family inet;
            family inet6;
            neighbor 10.255.0.2;
            neighbor 10.255.0.3;
        }
    }
}
```

There is no OSPF or IS-IS. Loopbacks must be reachable by static routes, or by
external BGP between directly connected routers.

## Maintenance

[`request maintenance start`](operations.md#take-a-router-out-of-service) moves traffic away
from a router, a neighbor or an interface. By default, advertised routes get the community
`graceful-shutdown` and received ones the local preference 0. Policies replace that, here
for a provider that does not know the community:

```axion
routing-options {
    router-id 192.0.2.1;
    autonomous-system 64496;
}
policy-options {
    community GRACEFUL_SHUTDOWN {
        members graceful-shutdown;
    }
    policy-statement IMPORT {
        term maintenance {
            from {
                community GRACEFUL_SHUTDOWN;
            }
            then {
                local-preference 0;
                accept;
            }
        }
        term all {
            then accept;
        }
    }
    policy-statement EXPORT {
        term own {
            from {
                protocol static;
            }
            then accept;
        }
    }
    policy-statement PREPEND {
        term all {
            then {
                as-path-prepend 3;
            }
        }
    }
}
protocols {
    bgp {
        group provider {
            type external;
            peer-as 64500;
            import IMPORT;
            export EXPORT;
            maintenance {
                export PREPEND;
            }
            neighbor 198.51.100.1;
        }
    }
}
```

`maintenance` can be in a neighbor, in a group or directly in `bgp`; the closest one
counts. Its policies get the routes that the normal ones accept. A route that they neither
accept nor reject is used with what they changed. With `reject`, it is withdrawn. A static
[`backup`](static.md#backup-routes) waits until the route is withdrawn or the session closed.

If an `import` policy for maintenance sets a local preference and the `export` policy of an
internal group sets another one, the other routers of the AS see the latter. A policy for
maintenance that matches `rpki` needs memory for a copy of what the neighbor sent, also
while there is no maintenance.

The first term of `IMPORT` is the other side of it: when a neighbor wants its traffic
moved away, its routes are only used if there are no others. This is not done without a
policy, because it lets the neighbor decide where your traffic goes.

## The routes of a neighbor

```
show bgp neighbor 192.0.2.1 routes                in the routing table, after the import policy
show bgp neighbor 192.0.2.1 routes active         only those that are used
show bgp neighbor 192.0.2.1 received-routes       as it sent them, needs keep-filtered
show bgp neighbor 192.0.2.1 advertised-routes     sent to it
show route filtered neighbor 192.0.2.1            rejected, needs keep-filtered
clear bgp neighbor 192.0.2.1 soft                 exchange the routes again
```

All but the last take an address or prefix, and `detail`. In the first one, `*` marks
the routes that are used; the others lost against another neighbor.
`show route neighbor 192.0.2.1` is the same.

`received-routes` has everything that the neighbor sent, with the attributes before your
policy changed them. Compare it with `routes` to see what the policy does.

`keep-filtered` on a group or neighbor remembers these routes. It is off by
default, as they need memory like accepted ones. `prefix-limit` does not count them, so
set a `receive-limit` in the `family` as well.

## RPKI

Every `rpki server` is a cache such as
[Routinator](https://routinator.docs.nlnetlabs.nl) that speaks RTR.
`address` is an address or a DNS name; names need `system name-server`. The router
looks them up again every five minutes and follows a change. If DNS fails, it keeps
the last address. As long as a name was never found, the server is `down` in
`show rpki`, and the log says why.

`set routing-options rpki server cache1 disable` turns a server off and keeps its
configuration; `delete` the word to use it again. What it said is forgotten at once, so
that without another server all routes are `unknown`.

If the memory does not suffice, the router stops BGP and all RPKI servers
[for a while](operations.md#when-the-memory-does-not-suffice). They are `stopped` in
`show rpki` then, and `show rpki server` says until when.

`from rpki invalid` matches in policies. When the data of the cache changes, or arrives
after the routes, as it does after a start, the routes are evaluated again. For that, the
router remembers what neighbors with such an import policy sent, as with `keep-filtered`. As long as no cache answers, all routes are `unknown`, so reject `invalid` and not
"everything but valid". The data needs [memory](memory.md#what-needs-memory), about 540 MB.

| | |
|---|---|
| `show rpki` | All servers, and how many prefixes each has sent |
| `show rpki server cache1` | One connection: address, instance, protocol, serial number of the data, when it was updated last and will be next, and when the data expires if the cache stays away |
| `show rpki prefixes 192.0.2.0/24` | The entries that decide about a prefix or address: its own, and those of larger networks around it |
| `show rpki prefixes as 65001` | What an AS may announce |
| `show rpki prefixes server cache1` | Only what this server says, to compare it with another one |
| `clear rpki server cache1` | Connect anew now, without waiting for the next attempt |

```
admin@edge1> show rpki prefixes 192.0.2.0/24
Prefix        Up to     AS  Servers
192.0.2.0/24    /24  65001  cache1 cache2
192.0.0.0/16    /20  65003  cache1 cache2
```

A route is `valid` if one of the entries has its origin AS and allows its length ("Up to"),
`invalid` if there are entries but none fits, and `unknown` without any. AS 0 means that
nobody may announce the prefix.

Settings of a server that are seldom needed. The server suggests times itself; yours come
first:

| | |
|---|---|
| `refresh-time` | Seconds between questions for new data (3600) |
| `retry-time` | Seconds until the next attempt after a failure (600) |
| `expire-time` | Seconds until the data is dropped if the server stays away (7200) |
| `version` | Newest version of the RTR protocol to use (1). Set 0 if an old server hangs up at once: the state is then `Transport-Error`, although its port can be reached |

## BMP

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
* `route-distinguisher` tells stations [which instance](vrf.md#bmp) a session is in.
* `address` can be a DNS name, [as with RPKI](#rpki).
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

## Displays

```
show bgp summary               all sessions, and totals
show bgp                       all sessions, and their accepted routes
show bgp neighbor 192.0.2.1    one of them, with timers and counters
show bgp neighbor 192.0.2.1 detail
                               also what both sides can do, limits, and what
                               happened to all updates
show route 1.1.1.1             best match, with all paths
show route 1.1.1.1 detail      all attributes of these paths, such as communities
show route www.example.com     best match for each address of a name
show route summary             size of the tables, memory of BIRD
show route after 10.0.0.0/8    routes behind a prefix
monitor bgp                    sessions and update rates, live
```

`IPv4` and `IPv6` count the routes of a neighbor that the import policy has accepted. Those
that were rejected or advertised are in `show bgp neighbor 192.0.2.1`.

`Passive` is a session that waits for the neighbor, such as a range of addresses for dynamic
neighbors. `Disabled` is one that is switched off: by `disable`, for maintenance, or
[for want of memory](operations.md#when-the-memory-does-not-suffice). `Down` is one
that the router has stopped because of an error, such as more routes than `prefix-limit`.
`show bgp neighbor` has the error. In the API and JSON, `state` is `Down` for both, and
`disabled` tells them apart.

### Why a route is not the active one

`show route 192.0.2.1 detail` tells for each path that is not active what the active one is better
at, as `Inactive reason`. Paths are compared in this order, and the first difference decides:

1. Preference: static routes before BGP, for example
2. There is a route to the next hop
3. Not stale, which is what `long-lived-graceful-restart-time` keeps of a neighbor that is gone
4. Higher local preference
5. Lower accumulated IGP metric (AIGP)
6. Shorter AS path; a set counts as one AS
7. Origin: IGP, EGP, incomplete
8. Lower MED, between paths from the same neighbor AS
9. From an external neighbor
10. Lower metric to the next hop
11. Lower router ID of the neighbor, or originator ID
12. Shorter cluster list
13. Lower address of the neighbor

With `multipath` in `routing-options forwarding-table`, paths also carry traffic that differ from
the active one only in AIGP or in 11 to 13. They are shown as not active nevertheless.

The reason is missing where it is not certain: if only some of the routes are asked for, such as
those of one neighbor, or if an AS path is too long to be shown. The same goes for paths that are
equal up to 8 if a session is down, or if both are from the same neighbor.

With RPKI servers, `RPKI` tells whether the origin of a path is valid. Lists of routes have it,
too.

In the API and JSON, these are `inactive_reason` and `rpki`. The reasons there are, in the order
above: `preference`, `next-hop`, `stale`, `local-preference`, `aigp`, `as-path-length`, `origin`,
`metric`, `external`, `igp-metric`, `router-id`, `cluster-list-length` and `neighbor-address`.

### Find routes

| Question | Command |
|---|---|
| What does AS 13335 announce? | `show route bgp origin-as 13335` |
| What passes AS 174? | `show route bgp through-as 174` |
| What comes directly from AS 174? | `show route bgp neighbor-as 174` |
| Where is 13335 right behind 174, at the end? | `show route bgp as-path "174 13335$"` |
| Which paths are longer than 8? | `show route bgp as-path-length 9-100` |
| Which routes carry a community? | `show route bgp community 174:*` |
| Which routes are invalid? | `show route bgp rpki invalid` |
| What is inside of a prefix? | `show route 10.0.0.0/8 orlonger` |
| How many? | `show route bgp origin-as 13335 count` |

All of them can be combined, also with `inet6`, `vrf`, `neighbor`, `active` and `orlonger`.
They work for the routes of a neighbor, too:
`show bgp neighbor 192.0.2.1 received-routes through-as 174`. Communities are written as in [policies](policy.md).
With a full table, a search takes about one to two seconds.

With an RPKI server in the configuration, lists of BGP routes have a column with the state of
each route: `valid`, `invalid` or `unknown`. Until a server has sent its data, all are `unknown`.

`rpki` judges by the last AS in the path, as policies do. A route from your own AS has an
empty path inside of it, and is `invalid` if a ROA covers it.

`as-path` takes a regular expression whose smallest unit is an AS, not a digit. In a session,
it needs quotes if it has spaces or brackets. From another shell, quote the whole command:
`ssh admin@edge1 'show route bgp as-path "174 13335$"'`.

| | |
|---|---|
| `174` | AS 174 anywhere in the path, but not 1745 |
| `174 13335` | One behind the other; `_` is the same as a space |
| `^174`, `13335$` | First, last |
| `^$` | Empty path, from your own AS |
| `.` | Any AS |
| `.*`, `.+` | Any number of them, at least one |
| `174+` | Once or more, such as with prepending |
| `[64512-65534]`, `(174\|3356)` | One of these |
| `^174 \| 3356$` | One or the other expression |
