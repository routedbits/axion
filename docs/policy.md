# Route policy

A policy is a list of terms. A route goes through them in order until one
accepts or rejects it. If none does, the next policy in `import` or `export` is
tried, and after the last one the route is rejected.
All statements are in the [reference](reference/configuration.md#policy-options).

* [Parameters and variables](#parameters-and-variables): one policy for many neighbors
* [Conditions](#conditions): what a term can ask for
* [Communities](#communities): set, add, remove
* [Actions](#actions): what a term can change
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
| `apply [ CLEAN OTHER(x=1) ]` | Run other policies here. They may decide; otherwise the term goes on |
| `accept`, `reject` | Decide |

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
