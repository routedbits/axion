# Route policy

A policy is a list of terms. A route goes through them in order until one
accepts or rejects it. If none does, the next policy in `import` or `export` is
tried, and after the last one the route is rejected.
All statements are in the [reference](reference/configuration.md#policy-options).

* [Parameters and variables](#parameters-and-variables): one policy for many neighbors
* [Conditions](#conditions): what a term can ask for
* [Communities](#communities): set, add, remove
* [Actions](#actions): what a term can change
* [Honor blackhole requests from a neighbor](#honor-blackhole-requests-from-a-neighbor): drop traffic to an address under attack
* [What the kernel gets](#what-the-kernel-gets): a policy for it, and a check for wrong routes

```
policy-statement NAME {
    parameter <name> { default <value>; }
    term <name> {
        from   { ... }     all of these must match
        except { ... }     none of these may match
        then   { ... }     what to do
    }
}
```

* Several values of one condition are alternatives:
  `from community [ A B ]` matches routes with either.
* `then` without `accept` or `reject` changes the route and goes on with the
  next term.
* Terms run in the order in which they are written. `insert ... term new before
  term old` moves them.

## Parameters and variables

One policy can serve all neighbors:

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
        prefix 198.18.0.0/16;
    }
    prefix-list AS64501 {
        prefix [ 198.19.0.0/16 2001:db8:19::/48 ];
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

| | |
|---|---|
| `parameter pref` | Given by whoever uses the policy: `PEER-IN(pref=50)`. Without `default` it must be given |
| `variable longest-path` | The same everywhere |
| `$local-as`, `$peer-as`, `$peer-address` | Set for each session |

A `$name` can stand in for any value, or be a part of it as in `AS$peer-as`.
Everything is checked at commit: a misspelled variable, or a neighbor without a
matching prefix list, is an error that names the neighbor.

## Conditions

| `from` / `except` | Matches |
|---|---|
| `protocol [ bgp static direct ]` | Where the route comes from |
| `family inet` | IPv4 or IPv6 (`inet6`) |
| `prefix-list NAME` | Exactly the prefixes in the list |
| `route-filter 10.0.0.0/8` | Exactly this prefix; `match orlonger`, `match longer` or `upto 24` for more |
| `community NAME`, `as-path NAME` | Any member of the named set |
| `neighbor-as`, `origin-as` | First and last AS in the path |
| `as-path-length 1-5`, `local-preference 100`, `metric 0-10` | Number or range |
| `next-hop 192.0.2.0/24` | BGP next hop |
| `rpki [ valid invalid unknown ]` | Origin validation |

`prefix-list` and `route-filter` together are alternatives too.

AS path patterns: `*` is any number of AS, `?` any one, `+` repeats the one
before: `as-path VIA-X { path "* 64510 *"; }`.

## Communities

A named set can mix all three kinds:

```axion
policy-options {
    community CUSTOMER-A {
        members [ 64496:100 64496:1:100 rt:64496:100 ];
    }
    community OUR-MARKS {
        members [ 64496:* 64496:*:* rt:64496:* ro:64496:* ];
    }
}
```

| Kind | Written as | Range |
|---|---|---|
| Standard | `64496:100`, or a name such as `no-export` and `blackhole` | AS and value up to 65535 |
| Large | `4200000000:1:100` | Each part up to 4294967295 |
| Extended | `rt:64496:100` (route target), `ro:64496:100` (route origin). An IPv4 address can stand for the AS | Value up to 4294967295; after an AS above 65535 or an address, up to 65535 |

`*` at the end stands for any value: `64496:1:*` or `64496:*:*`, but not `64496:*:1`. Sets with it can be matched and deleted, not
added. `set` replaces standard and large communities and leaves extended ones alone, because
others may need them; `delete` removes those too. Some routers send an extended community with a
small AS number in the format for large ones. It looks the same, but does not match.

## Actions

| `then` | |
|---|---|
| `local-preference 200`, `+10`, `-10` | Set or change |
| `metric 5`, `+5`, `-5` | MED |
| `community { set A; add B; delete C; }` | `delete` also takes sets with `*`, such as `64496:*:*` |
| `as-path-prepend 2` | Prepend the own AS |
| `next-hop 192.0.2.9` | Change the BGP next hop |
| `next-hop discard` | Drop the packets that follow the route. For policies that import routes. It does not decide: `accept` is still needed. A later `next-hop` with an address does not undo it |
| `apply [ CLEAN OTHER(x=1) ]` | Run other policies here. They may decide; otherwise the term goes on |
| `accept`, `reject` | Decide |

## Honor blackhole requests from a neighbor

A customer whose address is under attack can ask you to drop the traffic to it: they
announce the address with the community `blackhole` (65535:666, RFC 7999). This router
does nothing special with that community unless a policy says so.

In this example, AS 64501 may request it for single addresses in its own prefixes:

```axion
routing-options {
    router-id 192.0.2.1;
    autonomous-system 64496;
}
policy-options {
    community BLACKHOLE {
        members blackhole;
    }
    community HONORED {
        members 64496:666;
    }
    community NO-EXPORT {
        members no-export;
    }
    policy-statement AS64501-IN {
        term clean {
            then {
                community {
                    delete HONORED;
                }
            }
        }
        term blackhole {
            from {
                community BLACKHOLE;
                route-filter 198.19.0.0/16 {
                    match longer;
                }
                route-filter 2001:db8:19::/48 {
                    match longer;
                }
            }
            except {
                route-filter 0.0.0.0/0 {
                    upto 31;
                }
                route-filter ::/0 {
                    upto 127;
                }
            }
            then {
                next-hop discard;
                community {
                    add [ HONORED NO-EXPORT ];
                }
                accept;
            }
        }
        term other-blackhole {
            from community BLACKHOLE;
            then reject;
        }
        term prefixes {
            from {
                route-filter 198.19.0.0/16 {
                    upto 24;
                }
                route-filter 2001:db8:19::/48;
            }
            then accept;
        }
    }
}
protocols {
    bgp {
        group customers {
            type external;
            import AS64501-IN;
            neighbor 192.0.2.12 {
                peer-as 64501;
                family inet {
                    prefix-limit 50;
                    prefix-limit-action block;
                }
            }
            neighbor 2001:db8::12 {
                peer-as 64501;
                family inet6 {
                    prefix-limit 50;
                    prefix-limit-action block;
                }
            }
        }
    }
}
```

| Term | |
|---|---|
| `clean` | Removes the community `HONORED`, which only this network may set |
| `blackhole` | Accepts only /32 and /128 routes: `except` excludes all shorter prefixes. The more specific route wins over the prefix that contains it, so only the traffic to this address is dropped. `HONORED` marks the route for your other routers |
| `other-blackhole` | Rejects every other request, such as one for a whole /24 or for an address of somebody else. Otherwise the next term could accept it as a normal route and pass the community on to your providers |
| `prefixes` | The normal announcements, no longer than /24 and /48 |

To verify, show the route. Its next hop is `blackhole`:

```
show route 198.19.0.66
show route 198.19.0.66 detail
show bgp neighbor 192.0.2.12 routes
```

* **Always limit requests to the prefixes of the neighbor.** Without the route filters, a
  neighbor can drop your traffic to any address on the internet.
* **With RPKI**, a /32 is usually `invalid`, because the ROA does not allow that length.
  Place the term `blackhole` before a term that rejects [invalid](bgp.md#rpki) routes.
* **Exclude your BGP neighbors and next hops** if their addresses are in the range of the
  neighbor: add `route-filter 198.19.255.0/24 { match orlonger; }` to `except`, for example.
  A request for a next hop also drops the traffic of all routes that resolve through it.
* `no-export` keeps the route in your AS. With `no-advertise` instead, no neighbor receives it.
* `prefix-limit` counts the routes that the policy accepts, requests and normal prefixes
  together. `block` ignores what exceeds it; the default closes the session.
* The traffic is dropped in both directions on interfaces with a
  [source check](firewall.md#source-addresses-that-cannot-be-right), because there is no route
  back to the address.
* The address is unreachable until the neighbor withdraws the route.

### Drop the traffic on all routers

Your other routers receive the request over internal sessions as a normal route and forward
the traffic to the router that accepted it. To drop the traffic where it enters your network,
use this import policy on the internal sessions of each router:

```axion
routing-options {
    router-id 192.0.2.2;
    autonomous-system 64496;
}
policy-options {
    community HONORED {
        members 64496:666;
    }
    policy-statement INTERNAL-IN {
        term blackhole {
            from community HONORED;
            except {
                route-filter 0.0.0.0/0 {
                    upto 31;
                }
                route-filter ::/0 {
                    upto 127;
                }
            }
            then {
                next-hop discard;
                accept;
            }
        }
        term rest {
            then accept;
        }
    }
}
protocols {
    bgp {
        group internal {
            type internal;
            import INTERNAL-IN;
            neighbor 192.0.2.1;
        }
    }
}
```

* **Match your own community, not `blackhole`.** Any network can add `blackhole` to its
  routes, and your other import policies may accept them as normal routes.
* **Delete your own community in the import policies of all external neighbors**, as the term
  `clean` does. Otherwise a neighbor can set it and have traffic dropped.
* The term `rest` is necessary: a route that no term accepts is rejected.

To send such a request to your own provider, see [Under attack](firewall.md#under-attack).

## What the kernel gets

`routing-options forwarding-table export` filters what is installed. A router
that only needs a few exits can take full tables for monitoring or as route
server and install a default route only, which saves more than a third of the
memory:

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

### Missing and wrong routes

Every 15 minutes the router compares the kernel with its routing table. It installs
routes that are missing, because the kernel refused them or another program removed
them, and corrects those that differ. New routes and changes do not wait for that.

With a full table, the comparison takes seconds, during which routes do not change.
`check-interval` sets how often it happens, in seconds, for each routing instance:

```
set routing-options forwarding-table check-interval 3600
```

* **A change of `check-interval` interrupts traffic**: all routes of the instance are
  removed from the kernel and installed again. With a million routes that takes about ten
  seconds.
* `show route summary` shows how many routes there are, and how many are in the kernel.
* `show log` has the reason if the kernel refused a route.
