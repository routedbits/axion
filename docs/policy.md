# Routing policy

Policies accept, reject, and modify routes. They apply to BGP neighbors (`import`, `export`), to
routes between [routing instances](vrf.md), and to the [forwarding
table](#forwarding-table-policy). All statements are in the
[reference](reference/configuration.md#policy-options).

* [Structure](#structure): policies, terms, evaluation order
* [Minimal configuration](#minimal-configuration): a prefix list and two policies
* [Parameters and variables](#parameters-and-variables): one policy for many neighbors
* [Match conditions](#match-conditions): prefix, AS path, community, RPKI state
* [Communities](#communities): standard, large, extended
* [Actions](#actions): preference, MED, communities, next hop
* [Blackhole routes](#blackhole-routes): discard traffic at the providers
* [Forwarding table policy](#forwarding-table-policy): which routes the kernel gets

## Structure

```
policy-statement NAME {
    parameter <name> { default <value>; }
    term <name> {
        from   { ... }     all of these conditions must match
        except { ... }     none of these conditions may match
        then   { ... }     actions
    }
}
```

* A route passes the terms in the configured order until one accepts or rejects it. If no term
  decides, the next policy in `import` or `export` is evaluated. After the last policy, the route
  is rejected.
* Several values of one condition are alternatives: `from community [ A B ]` matches routes with
  either community.
* A `then` without `accept` or `reject` modifies the route, and evaluation continues with the next
  term.
* New terms are added at the end. `insert ... term new before term old` moves a term.

## Minimal configuration

Accept a neighbor's prefixes with a local preference, and advertise your own:

```axion
routing-options {
    router-id 192.0.2.1;
    autonomous-system 64496;
    static {
        203.0.113.0/24 {
            discard;
        }
    }
}
policy-options {
    prefix-list PARTNER {
        prefix [ 198.51.100.0/24 2001:db8:511::/48 ];
    }
    policy-statement PARTNER-IN {
        term registered {
            from prefix-list PARTNER;
            then {
                local-preference 200;
                accept;
            }
        }
        term rest {
            then reject;
        }
    }
    policy-statement PARTNER-OUT {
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
        group partner {
            type external;
            import PARTNER-IN;
            export PARTNER-OUT;
            neighbor 192.0.2.11 {
                peer-as 64511;
            }
        }
    }
}
```

To verify a policy, compare the routes before and after it:
`show bgp neighbor 192.0.2.11 received-routes` and `routes`, see [Routes of a
neighbor](bgp.md#routes-of-a-neighbor).

## Parameters and variables

Parameters adapt one policy to many neighbors:

```axion
routing-options {
    router-id 192.0.2.1;
    autonomous-system 64496;
}
policy-options {
    variable longest-path {
        value 1-20;
    }
    prefix-list AS64500 {
        prefix 198.51.100.0/24;
    }
    prefix-list AS64501 {
        prefix [ 203.0.113.0/24 2001:db8:19::/48 ];
    }
    community PEER {
        members 64496:2:1;
    }
    community BACKUP {
        members 64496:2:2;
    }
    policy-statement PEER-IN {
        parameter pref {
            description "Local preference";
            default 100;
        }
        parameter tag;
        term own-prefixes {
            from {
                prefix-list AS$peer-as;
                neighbor-as $peer-as;
                as-path-length $longest-path;
            }
            then {
                local-preference $pref;
                community {
                    add $tag;
                }
                accept;
            }
        }
    }
}
protocols {
    bgp {
        group peers {
            type external;
            import PEER-IN(tag=PEER);
            neighbor 192.0.2.11 {
                peer-as 64500;
            }
            neighbor 192.0.2.12 {
                peer-as 64501;
                import PEER-IN(tag=BACKUP,pref=50);
            }
        }
    }
}
```

| Element | Meaning |
|---|---|
| `parameter pref` | Value that is passed by the user of the policy: `PEER-IN(pref=50)`. Required unless it has a `default` |
| `variable longest-path` | Value with the same meaning in all policies |
| `$local-as`, `$peer-as`, `$peer-address` | Set automatically for each session |

`$name` can replace any value, or a part of it, as in `AS$peer-as`. The commit checks every use. An
unknown variable, or a neighbor without a matching prefix list, causes an error that names the
neighbor.

## Match conditions

| `from` / `except` | Matches |
|---|---|
| `protocol [ bgp static direct ]` | Source of the route |
| `family inet` | IPv4, or IPv6 with `inet6` |
| `prefix-list NAME` | Exactly the prefixes in the list |
| `route-filter 10.0.0.0/8` | Exactly this prefix. `match orlonger`, `match longer`, or `upto 24` extend it to more specific prefixes |
| `community NAME` | Any member of the named set |
| `as-path NAME` | Any pattern of the named set |
| `neighbor-as`, `origin-as` | First and last AS in the path |
| `as-path-length 1-5`, `local-preference 100`, `metric 0-10` | A number or a range |
| `next-hop 192.0.2.0/24` | BGP next hop |
| `rpki [ valid invalid unknown ]` | [Origin validation](rpki.md) state |

`prefix-list` and `route-filter` in the same term are alternatives.

AS path patterns: `*` matches any number of AS numbers, `?` matches exactly one, and `+` repeats
the previous one. For example, `as-path VIA-X { path "* 64510 *"; }`.

## Communities

A named set can contain all three types:

```axion
policy-options {
    community CUSTOMER-A {
        members [ 64496:100 64496:1:100 rt:64496:100 ];
    }
    community OWN-COMMUNITIES {
        members [ 64496:* 64496:*:* rt:64496:* ro:64496:* ];
    }
}
```

| Type | Format | Range |
|---|---|---|
| Standard | `64496:100`, or a name such as `no-export` and `blackhole` | AS and value up to 65535 |
| Large | `64496:1:100` | Each part up to 4294967295 |
| Extended | `rt:64496:100` (route target), `ro:64496:100` (route origin). An IPv4 address can replace the AS | Value up to 4294967295. After an AS above 65535 or an address, up to 65535 |

* `*` at the end matches any value: `64496:1:*` or `64496:*:*`, but not `64496:*:1`. Sets with `*`
  can be matched and deleted, but not added.
* `set` replaces all standard and large communities. It keeps extended communities, because other
  routers may depend on them. `delete` also removes extended communities.
* Some routers send extended communities with a 2-byte AS number in the format for 4-byte AS
  numbers. These look the same, but do not match.

## Actions

| `then` | Effect |
|---|---|
| `local-preference 200`, `+10`, `-10` | Set or adjust the local preference |
| `metric 5`, `+5`, `-5` | Set or adjust the MED |
| `community { set A; add B; delete C; }` | Modify communities. `delete` also accepts sets with `*` |
| `as-path-prepend 2` | Prepend your own AS number |
| `next-hop 192.0.2.9` | Change the BGP next hop |
| `apply [ CLEAN OTHER(x=1) ]` | Evaluate other policies. If they do not decide, the term continues |
| `accept`, `reject` | End the evaluation |

## Blackhole routes

An export policy can add the community `blackhole`, so that providers discard the traffic to an
address under attack. [DDoS mitigation](firewall.md#ddos-mitigation) has a complete example.

## Forwarding table policy

`routing-options forwarding-table export` selects the routes that are installed in the kernel. For
example, a route server, or a router that receives full tables for monitoring, can install only a
default route. This saves more than a third of the memory of a full table:

```axion
routing-options {
    forwarding-table {
        export SMALL-FIB;
    }
}
policy-options {
    policy-statement SMALL-FIB {
        term default {
            from {
                route-filter 0.0.0.0/0;
                route-filter ::/0;
            }
            then accept;
        }
        term local {
            from protocol [ static direct ];
            then accept;
        }
        term rest {
            then reject;
        }
    }
}
```

Routes that no term decides are installed, so the last term must reject the rest.

### Consistency check

Every 15 minutes, the router compares the kernel with its routing table. It installs missing
routes, for example routes that another program deleted, and corrects different ones. New and
changed routes are always installed immediately.

With a full table, the comparison takes several seconds, and routes do not change during this time.
`check-interval` sets the interval in seconds for each routing instance:

```
set routing-options forwarding-table check-interval 3600
```

* **A change of `check-interval` interrupts traffic**, because all routes of the instance are
  removed from the kernel and installed again. This takes about ten seconds for a million routes.
* `show route summary` shows the number of routes, and how many of them are in the kernel.
* `show log` contains the reason if the kernel refused a route.
